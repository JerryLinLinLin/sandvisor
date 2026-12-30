using System.Diagnostics;
using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Security.Cryptography.Pkcs;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Sandvisor.Core.Interop;
using Sandvisor.Core.Models;

namespace Sandvisor.Service.Detection;

/// <summary>
/// Pure .NET 10 Native AOT independent Host-side Authenticode verifier.
/// <para>
/// Independently decodes primary and nested (<c>1.3.6.1.4.1.311.2.4.1</c>) PKCS#7 <see cref="SignedCms"/>
/// signatures, validates cryptographic signatures and <c>SpcIndirectDataContent</c> digests against
/// the PE SHA-256 Authentihash, verifies both RFC 3161 timestamps and legacy PKCS#9 countersignatures,
/// builds offline Host <see cref="X509Chain"/> paths (<see cref="X509RevocationMode.Offline"/>, zero network I/O),
/// checks every chain element against Host <c>LocalMachine\Disallowed</c>, enforces strict Google/Microsoft
/// Omaha tag exemption, and caches cryptographic results in a shared 4,096-entry thread-safe LRU cache.
/// </para>
/// </summary>
internal sealed class HostAuthenticodeVerifier
{
    public const int MaxL2CacheEntries = 4096;
    public const int MaxPublisherNameChars = 64;

    private const int MaxCertBlobCacheEntries = 512;
    private const long MaxCertBlobCacheTotalBytes = 16L * 1024 * 1024;
    private const int MaxNestedSignatureDepth = 2;
    private const int MaxSignaturesPerBlob = 8;

    private const string SpcIndirectDataContentOid = "1.3.6.1.4.1.311.2.1.4";
    private const string NestedSignatureOid = "1.3.6.1.4.1.311.2.4.1";
    private const string Rfc3161TimestampOid = "1.3.6.1.4.1.311.3.3.1";
    private const string Pkcs9SigningTimeOid = "1.2.840.113549.1.9.5";
    private const string CodeSigningEkuOid = "1.3.6.1.5.5.7.3.3";
    private const string TimeStampingEkuOid = "1.3.6.1.5.5.7.3.8";
    private const string WindowsSystemComponentVerificationOid = "1.3.6.1.4.1.311.10.3.6";
    private const string ProtectedProcessLightVerificationOid = "1.3.6.1.4.1.311.10.3.22";
    private const string WindowsTcbComponentOid = "1.3.6.1.4.1.311.10.3.23";
    private const string ProtectedProcessVerificationOid = "1.3.6.1.4.1.311.10.3.24";

    private const string Md5Oid = "1.2.840.113549.2.5";
    private const string Sha1Oid = "1.3.14.3.2.26";
    private const string Sha256Oid = "2.16.840.1.101.3.4.2.1";
    private const string Sha384Oid = "2.16.840.1.101.3.4.2.2";
    private const string Sha512Oid = "2.16.840.1.101.3.4.2.3";

    private static readonly TimeSpan s_disallowedStoreRefreshInterval = TimeSpan.FromSeconds(60);

    private readonly record struct L2CacheKey(string AuthentihashSha256Hex, string CertBlobSha256Hex)
        : IEquatable<L2CacheKey>
    {
        public bool Equals(L2CacheKey other) =>
            string.Equals(AuthentihashSha256Hex, other.AuthentihashSha256Hex, StringComparison.OrdinalIgnoreCase)
            && string.Equals(CertBlobSha256Hex, other.CertBlobSha256Hex, StringComparison.OrdinalIgnoreCase);

        public override int GetHashCode() =>
            HashCode.Combine(
                StringComparer.OrdinalIgnoreCase.GetHashCode(AuthentihashSha256Hex),
                StringComparer.OrdinalIgnoreCase.GetHashCode(CertBlobSha256Hex));
    }

    private static readonly HashSet<string> s_microsoftRootCaSha256Thumbprints = new(StringComparer.OrdinalIgnoreCase)
    {
        "885DE64C340E3EA70658F01E1145F957FCDA27AABEEA1AB9FAA9FDB0102D4077", // Microsoft Root Certificate Authority
        "F38406E540D7A9D90CB4A9479299640FFB6DF9E224ECC7A01C0D9558D8DAD77D", // Microsoft Root Authority (1997)
        "8A5E4881D42F7475E8EC3726FCD5E51884AA04DAA9FA7ADAC8CD26452CF885D4", // Symantec Enterprise Mobile Root for Microsoft
        "847DF6A78497943F27FC72EB93F9A637320A02B561D0A91B09E87A7807ED7C61", // Microsoft Root Certificate Authority 2011
        "4898B1749717A594A2030F47C83C272BD14BAE3DCEB2EAE382174EF2EC1C75C9", // Microsoft Authenticode(tm) Root Authority
        "DF545BF919A2439C36983B54CDFC903DFA4F37D3996D8D84B4C31EEC6F3C163E", // Microsoft Root Certificate Authority 2010
        "3FD4BE8BAAD2F26E1BDE06C7584BB720DD1A972D111F5A4999BC44B08FB4960D", // Microsoft ECC TS Root Certificate Authority 2018
        "6EF914723F089D2ADAFF98D470A3651CCF1768E559FBDCC0FAAA640AA12E5753", // Microsoft Time Stamping Service Root (1997)
        "CACA93B9D23D2B6FA76E8B8471931E0DF3EC6F63AF3CDBB936C41954A1872326", // Microsoft ECC Product Root Certificate Authority 2018
        "65AF95F4BE86847344634282F941B2E605063EF0C8542F014CA088D182109E4F", // Microsoft Time Stamp Root Certificate Authority 2014
        "5367F20C7ADE0E2BCA790915056D086B720C33C1FA2A2661ACF787E3292E1270", // Microsoft Identity Verification Root CA 2020
        "C741F70F4B2A8D88BF2E71C14122EF53EF10EBA0CFA5E64CFA20F418853073E0", // Microsoft RSA Root Certificate Authority 2017
    };

    private sealed record CachedCryptoResult(
        ImageSignatureTrustTier BaseTrustTier,
        bool CryptoAndChainValid,
        bool HasValidTimestamp,
        DateTimeOffset? TimestampUtc,
        string? VerifiedPublisherOrg,
        string? VerifiedSignerCommonName,
        string? LeafThumbprintSha256,
        string? RootThumbprintSha256,
        string? DigestAlgorithmOid,
        bool EligibleForOmahaExemption,
        HostAuthenticodeAnomalies CryptoAnomalies,
        IReadOnlyList<string>? ChainThumbprints = null,
        DateTimeOffset? ValidUntilUtc = null,
        long DisallowedSnapshotVersion = 0L);

    private readonly record struct L2CacheEntry(L2CacheKey Key, CachedCryptoResult Value);

    private readonly record struct CertBlobCacheEntry(string CertBlobSha256Hex, byte[] DerBytes);

    private sealed record SingleSignatureEvaluation(
        bool DigestMatchesSha256,
        bool DigestMismatch,
        bool IsWeakDigest,
        bool CryptoSignatureValid,
        bool ChainValid,
        bool IsRevoked,
        bool IsExpiredWithoutTimestamp,
        bool MissingCodeSigningEku,
        bool HasValidTimestamp,
        DateTimeOffset? TimestampUtc,
        ImageSignatureTrustTier TrustTier,
        string? RawPublisherOrg,
        string? RawCommonName,
        string? LeafThumbprintSha256,
        string? RootThumbprintSha256,
        string? DigestAlgorithmOid,
        bool EligibleForOmahaExemption,
        IReadOnlyList<string>? ChainThumbprints = null,
        DateTimeOffset? ValidUntilUtc = null);

    private readonly Lock _cacheLock = new();
    private readonly Dictionary<L2CacheKey, LinkedListNode<L2CacheEntry>> _l2Map = [];
    private readonly LinkedList<L2CacheEntry> _l2Order = new();

    private readonly Lock _certBlobLock = new();
    private readonly Dictionary<string, LinkedListNode<CertBlobCacheEntry>> _certBlobMap =
        new(StringComparer.OrdinalIgnoreCase);
    private readonly LinkedList<CertBlobCacheEntry> _certBlobOrder = new();
    private long _certBlobTotalBytes;

    private readonly Lock _disallowedLock = new();
    private readonly Func<IReadOnlySet<string>>? _disallowedThumbprintsOverride;
    private readonly IReadOnlyList<byte[]>? _testCustomTrustRootsDer;
    private HashSet<string> _cachedDisallowedThumbprints = new(StringComparer.OrdinalIgnoreCase);
    private long _lastDisallowedRefreshTimestamp;
    private long _disallowedSnapshotVersion = 1L;

    public HostAuthenticodeVerifier()
        : this(disallowedThumbprintsOverride: null, testCustomTrustRootsDer: null)
    {
    }

    internal HostAuthenticodeVerifier(
        Func<IReadOnlySet<string>>? disallowedThumbprintsOverride = null,
        IReadOnlyList<byte[]>? testCustomTrustRootsDer = null)
    {
        _disallowedThumbprintsOverride = disallowedThumbprintsOverride;
        _testCustomTrustRootsDer = testCustomTrustRootsDer;
    }

    internal int CachedL2EntryCount
    {
        get
        {
            lock (_cacheLock)
            {
                return _l2Map.Count;
            }
        }
    }

    /// <summary>
    /// Verifies a static PE inspection result captured on the Host (pre-Slice-0 launch pre-verification
    /// or offline VHDX inspection).
    /// </summary>
    public HostAuthenticodeVerificationResult VerifyStaticInspection(
        PeStaticInspectionResult inspection,
        GuestImageHeaderMatchState liveHeaderState = GuestImageHeaderMatchState.NotChecked)
    {
        ArgumentNullException.ThrowIfNull(inspection);

        return VerifyCore(
            isPe: inspection.IsPe,
            staticFlags: inspection.Flags,
            authentihashSha256Hex: inspection.AuthentihashSha256Hex,
            certBlobSha256Hex: inspection.CertBlobSha256Hex,
            embeddedPkcs7Der: inspection.EmbeddedPkcs7Der,
            liveHeaderState: liveHeaderState,
            marker: inspection.VersionProfile.Marker,
            versionCompanyName: inspection.VersionProfile.CompanyName,
            versionProductName: inspection.VersionProfile.ProductName,
            versionOriginalFileName: inspection.VersionProfile.OriginalFileName);
    }

    /// <summary>
    /// Verifies an untrusted Guest-reported Tag 7 image signature event exclusively using Host crypto and trust stores.
    /// </summary>
    public HostAuthenticodeVerificationResult VerifyGuestEvent(GuestProcessImageSignatureEvent guestEvent)
    {
        ArgumentNullException.ThrowIfNull(guestEvent);

        bool isPe = (guestEvent.StaticFlags & PeStaticAnomalies.NotPe) == 0;
        return VerifyCore(
            isPe: isPe,
            staticFlags: guestEvent.StaticFlags,
            authentihashSha256Hex: guestEvent.AuthentihashSha256Hex,
            certBlobSha256Hex: guestEvent.CertBlobSha256Hex,
            embeddedPkcs7Der: guestEvent.EmbeddedPkcs7Der,
            liveHeaderState: guestEvent.LiveHeaderState,
            marker: guestEvent.Marker,
            versionCompanyName: guestEvent.CompanyName,
            versionProductName: guestEvent.ProductName,
            versionOriginalFileName: guestEvent.OriginalFileName);
    }

    internal static string? SanitizeVerifiedPublisherText(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw))
        {
            return null;
        }

        var sb = new StringBuilder(Math.Min(raw.Length, MaxPublisherNameChars));
        bool lastWasSpace = true;

        for (int i = 0; i < raw.Length && sb.Length < MaxPublisherNameChars; i++)
        {
            char c = raw[i];
            if (c < 0x20 || c > 0x7E)
            {
                continue;
            }

            // Strip prompt-injection / log-delimiter characters cleanly.
            if (c is '|' or ';' or '<' or '>' or '`' or '"' or '\'' or '\\' or '{' or '}' or '[' or ']' or '=' or ':')
            {
                continue;
            }

            if (c == ' ')
            {
                if (lastWasSpace)
                {
                    continue;
                }

                sb.Append(' ');
                lastWasSpace = true;
            }
            else
            {
                sb.Append(c);
                lastWasSpace = false;
            }
        }

        string sanitized = sb.ToString().Trim();
        return sanitized.Length == 0 ? null : sanitized;
    }

    private HostAuthenticodeVerificationResult VerifyCore(
        bool isPe,
        PeStaticAnomalies staticFlags,
        string? authentihashSha256Hex,
        string? certBlobSha256Hex,
        byte[]? embeddedPkcs7Der,
        GuestImageHeaderMatchState liveHeaderState,
        PeInstallerRuntimeMarker marker,
        string? versionCompanyName,
        string? versionProductName,
        string? versionOriginalFileName)
    {
        HostAuthenticodeAnomalies staticAnomalies = HostAuthenticodeAnomalies.None;

        if ((staticFlags & PeStaticAnomalies.MalformedEmbeddedCertTable) != 0)
        {
            staticAnomalies |= HostAuthenticodeAnomalies.MalformedEmbeddedCertTable;
        }

        if ((staticFlags & PeStaticAnomalies.CertPaddingAnomaly) != 0)
        {
            staticAnomalies |= HostAuthenticodeAnomalies.CertPaddingAnomaly;
        }

        if ((staticFlags & PeStaticAnomalies.UnverifiedTrailingOverlay) != 0)
        {
            staticAnomalies |= HostAuthenticodeAnomalies.UnverifiedTrailingOverlay;
        }

        if ((staticFlags & PeStaticAnomalies.OversizedDigestSkipped) != 0)
        {
            staticAnomalies |= HostAuthenticodeAnomalies.OversizedDigestSkipped;
        }

        if (liveHeaderState == GuestImageHeaderMatchState.ToctouMismatch)
        {
            staticAnomalies |= HostAuthenticodeAnomalies.ToctouMismatch;
        }

        if (!isPe)
        {
            return new HostAuthenticodeVerificationResult(
                TrustTier: ImageSignatureTrustTier.Unknown,
                SignatureValid: false,
                HasValidTimestamp: false,
                TimestampUtc: null,
                VerifiedPublisherOrg: null,
                VerifiedSignerCommonName: null,
                LeafThumbprintSha256: null,
                RootThumbprintSha256: null,
                AuthentihashSha256Hex: null,
                CertBlobSha256Hex: null,
                DigestAlgorithmOid: null,
                OmahaTagExempted: false,
                Anomalies: staticAnomalies,
                Marker: marker,
                VersionCompanyName: versionCompanyName,
                VersionProductName: versionProductName,
                VersionOriginalFileName: versionOriginalFileName);
        }

        // Unsigned fast path: no embedded signature table.
        if ((staticFlags & PeStaticAnomalies.Unsigned) != 0)
        {
            ImageSignatureTrustTier unsignedTier = liveHeaderState == GuestImageHeaderMatchState.ToctouMismatch
                ? ImageSignatureTrustTier.Tampered
                : ImageSignatureTrustTier.Unsigned;
            return new HostAuthenticodeVerificationResult(
                TrustTier: unsignedTier,
                SignatureValid: false,
                HasValidTimestamp: false,
                TimestampUtc: null,
                VerifiedPublisherOrg: null,
                VerifiedSignerCommonName: null,
                LeafThumbprintSha256: null,
                RootThumbprintSha256: null,
                AuthentihashSha256Hex: null,
                CertBlobSha256Hex: null,
                DigestAlgorithmOid: null,
                OmahaTagExempted: false,
                Anomalies: staticAnomalies,
                Marker: marker,
                VersionCompanyName: versionCompanyName,
                VersionProductName: versionProductName,
                VersionOriginalFileName: versionOriginalFileName);
        }

        if ((staticFlags & PeStaticAnomalies.MalformedEmbeddedCertTable) != 0)
        {
            return new HostAuthenticodeVerificationResult(
                TrustTier: ImageSignatureTrustTier.Tampered,
                SignatureValid: false,
                HasValidTimestamp: false,
                TimestampUtc: null,
                VerifiedPublisherOrg: null,
                VerifiedSignerCommonName: null,
                LeafThumbprintSha256: null,
                RootThumbprintSha256: null,
                AuthentihashSha256Hex: authentihashSha256Hex,
                CertBlobSha256Hex: certBlobSha256Hex,
                DigestAlgorithmOid: null,
                OmahaTagExempted: false,
                Anomalies: staticAnomalies,
                Marker: marker,
                VersionCompanyName: versionCompanyName,
                VersionProductName: versionProductName,
                VersionOriginalFileName: versionOriginalFileName);
        }

        if ((staticFlags & (PeStaticAnomalies.OversizedDigestSkipped | PeStaticAnomalies.OversizedCertBlobSkipped | PeStaticAnomalies.InspectionReadFailed)) != 0
            || string.IsNullOrWhiteSpace(authentihashSha256Hex))
        {
            bool hasOmahaOnUnverified = (staticFlags & PeStaticAnomalies.HasValidOmahaTag) != 0;
            if (hasOmahaOnUnverified)
            {
                staticAnomalies |= HostAuthenticodeAnomalies.CertPaddingAnomaly;
            }

            ImageSignatureTrustTier fallbackTier = HasTamperAnomaly(staticAnomalies)
                ? ImageSignatureTrustTier.Tampered
                : ImageSignatureTrustTier.Unknown;
            return new HostAuthenticodeVerificationResult(
                TrustTier: fallbackTier,
                SignatureValid: false,
                HasValidTimestamp: false,
                TimestampUtc: null,
                VerifiedPublisherOrg: null,
                VerifiedSignerCommonName: null,
                LeafThumbprintSha256: null,
                RootThumbprintSha256: null,
                AuthentihashSha256Hex: authentihashSha256Hex,
                CertBlobSha256Hex: certBlobSha256Hex,
                DigestAlgorithmOid: null,
                OmahaTagExempted: false,
                Anomalies: staticAnomalies,
                Marker: marker,
                VersionCompanyName: versionCompanyName,
                VersionProductName: versionProductName,
                VersionOriginalFileName: versionOriginalFileName);
        }

        // Normalize certBlobHash and retain/retrieve PKCS#7 DER across session-deduplicated Tag 7 events.
        string? effectiveCertHash = certBlobSha256Hex;
        byte[]? effectiveDer = embeddedPkcs7Der;
        if (effectiveDer is { Length: > 0 })
        {
            string computedCertHash = Convert.ToHexStringLower(SHA256.HashData(effectiveDer));
            effectiveCertHash = computedCertHash;
            StoreCertBlob(computedCertHash, effectiveDer);
        }
        else if (!string.IsNullOrWhiteSpace(effectiveCertHash))
        {
            effectiveDer = TryGetCertBlob(effectiveCertHash);
        }

        // Check L2 content-addressed LRU cache keyed strictly by (Authentihash, CertBlobSha256).
        CachedCryptoResult? cryptoResult = null;
        bool canUseL2 = !string.IsNullOrWhiteSpace(authentihashSha256Hex) && !string.IsNullOrWhiteSpace(effectiveCertHash);
        L2CacheKey l2Key = canUseL2
            ? new L2CacheKey(authentihashSha256Hex!, effectiveCertHash!)
            : default;

        if (canUseL2)
        {
            CachedCryptoResult? candidate = TryGetL2(l2Key);
            if (candidate is not null && !IsL2EntryStale(candidate))
            {
                cryptoResult = candidate;
            }
        }

        if (cryptoResult is null)
        {
            if (effectiveDer is not { Length: > 0 })
            {
                // Deduplicated cert blob missing on Host and not in L2 cache -> fail closed as Unknown (never trust!).
                if ((staticFlags & PeStaticAnomalies.HasValidOmahaTag) != 0)
                {
                    staticAnomalies |= HostAuthenticodeAnomalies.CertPaddingAnomaly;
                }

                return new HostAuthenticodeVerificationResult(
                    TrustTier: HasTamperAnomaly(staticAnomalies) ? ImageSignatureTrustTier.Tampered : ImageSignatureTrustTier.Unknown,
                    SignatureValid: false,
                    HasValidTimestamp: false,
                    TimestampUtc: null,
                    VerifiedPublisherOrg: null,
                    VerifiedSignerCommonName: null,
                    LeafThumbprintSha256: null,
                    RootThumbprintSha256: null,
                    AuthentihashSha256Hex: authentihashSha256Hex,
                    CertBlobSha256Hex: effectiveCertHash,
                    DigestAlgorithmOid: null,
                    OmahaTagExempted: false,
                    Anomalies: staticAnomalies,
                    Marker: marker,
                    VersionCompanyName: versionCompanyName,
                    VersionProductName: versionProductName,
                    VersionOriginalFileName: versionOriginalFileName);
            }

            cryptoResult = VerifyPkcs7Cryptographically(authentihashSha256Hex!, effectiveDer);
            if (canUseL2)
            {
                PutL2(l2Key, cryptoResult);
            }
        }

        // Merge cached cryptographic verdict with per-instance static/live anomalies and Omaha exemption policy.
        HostAuthenticodeAnomalies combinedAnomalies = staticAnomalies | cryptoResult.CryptoAnomalies;
        bool hasOmahaTag = (staticFlags & PeStaticAnomalies.HasValidOmahaTag) != 0;
        bool omahaExempted = false;

        if (hasOmahaTag)
        {
            if (cryptoResult.CryptoAndChainValid
                && cryptoResult.EligibleForOmahaExemption
                && !HasTamperAnomaly(combinedAnomalies)
                && (combinedAnomalies & HostAuthenticodeAnomalies.RevokedCert) == 0)
            {
                omahaExempted = true;
            }
            else
            {
                // Omaha tag on unsigned, untrusted, tampered, or non-Google/Microsoft binary is NOT exempt!
                combinedAnomalies |= HostAuthenticodeAnomalies.CertPaddingAnomaly;
            }
        }

        bool isTampered = HasTamperAnomaly(combinedAnomalies);
        bool isRevoked = (combinedAnomalies & HostAuthenticodeAnomalies.RevokedCert) != 0;

        bool finalSignatureValid = cryptoResult.CryptoAndChainValid && !isTampered && !isRevoked;

        ImageSignatureTrustTier finalTier;
        if (isTampered)
        {
            finalTier = ImageSignatureTrustTier.Tampered;
        }
        else if (isRevoked)
        {
            finalTier = ImageSignatureTrustTier.Revoked;
        }
        else if (finalSignatureValid)
        {
            finalTier = cryptoResult.BaseTrustTier;
        }
        else
        {
            finalTier = cryptoResult.BaseTrustTier;
        }

        return new HostAuthenticodeVerificationResult(
            TrustTier: finalTier,
            SignatureValid: finalSignatureValid,
            HasValidTimestamp: cryptoResult.HasValidTimestamp,
            TimestampUtc: cryptoResult.TimestampUtc,
            VerifiedPublisherOrg: finalSignatureValid ? cryptoResult.VerifiedPublisherOrg : null,
            VerifiedSignerCommonName: finalSignatureValid ? cryptoResult.VerifiedSignerCommonName : null,
            LeafThumbprintSha256: cryptoResult.LeafThumbprintSha256,
            RootThumbprintSha256: cryptoResult.RootThumbprintSha256,
            AuthentihashSha256Hex: authentihashSha256Hex,
            CertBlobSha256Hex: effectiveCertHash,
            DigestAlgorithmOid: cryptoResult.DigestAlgorithmOid,
            OmahaTagExempted: omahaExempted,
            Anomalies: combinedAnomalies,
            Marker: marker,
            VersionCompanyName: versionCompanyName,
            VersionProductName: versionProductName,
            VersionOriginalFileName: versionOriginalFileName);
    }

    private CachedCryptoResult VerifyPkcs7Cryptographically(string expectedAuthentihashSha256Hex, byte[] pkcs7Der)
    {
        List<SignedCms> allSignatures = DecodePrimaryAndNestedSignatures(pkcs7Der, out bool malformed);
        if (malformed || allSignatures.Count == 0)
        {
            return new CachedCryptoResult(
                BaseTrustTier: ImageSignatureTrustTier.Tampered,
                CryptoAndChainValid: false,
                HasValidTimestamp: false,
                TimestampUtc: null,
                VerifiedPublisherOrg: null,
                VerifiedSignerCommonName: null,
                LeafThumbprintSha256: null,
                RootThumbprintSha256: null,
                DigestAlgorithmOid: null,
                EligibleForOmahaExemption: false,
                CryptoAnomalies: HostAuthenticodeAnomalies.MalformedEmbeddedCertTable);
        }

        (IReadOnlySet<string> disallowedThumbprints, long disallowedVersion) = GetDisallowedThumbprintsSnapshotWithVersion();
        var evaluations = new List<SingleSignatureEvaluation>(allSignatures.Count);

        for (int i = 0; i < allSignatures.Count; i++)
        {
            if (EvaluateSignedCms(
                allSignatures[i],
                expectedAuthentihashSha256Hex,
                disallowedThumbprints,
                evaluations))
            {
                malformed = true;
            }
        }

        if (malformed || evaluations.Count == 0)
        {
            return new CachedCryptoResult(
                BaseTrustTier: ImageSignatureTrustTier.Tampered,
                CryptoAndChainValid: false,
                HasValidTimestamp: false,
                TimestampUtc: null,
                VerifiedPublisherOrg: null,
                VerifiedSignerCommonName: null,
                LeafThumbprintSha256: null,
                RootThumbprintSha256: null,
                DigestAlgorithmOid: null,
                EligibleForOmahaExemption: false,
                CryptoAnomalies: HostAuthenticodeAnomalies.MalformedEmbeddedCertTable,
                DisallowedSnapshotVersion: disallowedVersion);
        }

        bool anyDigestMismatch = false;
        bool anyCryptoInvalid = false;
        bool anyRevoked = false;
        bool anyWeakOnly = true;
        SingleSignatureEvaluation? bestValid = null;
        SingleSignatureEvaluation? bestSha256 = null;
        SingleSignatureEvaluation fallbackEval = evaluations[0];

        for (int i = 0; i < evaluations.Count; i++)
        {
            SingleSignatureEvaluation ev = evaluations[i];
            if (ev.DigestMismatch)
            {
                anyDigestMismatch = true;
            }

            if (!ev.CryptoSignatureValid)
            {
                anyCryptoInvalid = true;
            }

            if (ev.IsRevoked)
            {
                anyRevoked = true;
            }

            if (!ev.IsWeakDigest)
            {
                anyWeakOnly = false;
            }

            if (ev.DigestMatchesSha256 && bestSha256 is null)
            {
                bestSha256 = ev;
            }

            if (ev.DigestMatchesSha256
                && ev.CryptoSignatureValid
                && ev.ChainValid
                && !ev.IsRevoked
                && !ev.IsExpiredWithoutTimestamp
                && !ev.MissingCodeSigningEku)
            {
                if (bestValid is null || ev.TrustTier < bestValid.TrustTier)
                {
                    bestValid = ev;
                }
            }
        }

        // If any signature had a SHA-256 hash mismatch or broken crypto signature, treat as tampered!
        if (anyDigestMismatch || anyCryptoInvalid)
        {
            HostAuthenticodeAnomalies tamperFlags = HostAuthenticodeAnomalies.None;
            if (anyDigestMismatch)
            {
                tamperFlags |= HostAuthenticodeAnomalies.SignatureHashMismatch;
            }

            if (anyCryptoInvalid)
            {
                tamperFlags |= HostAuthenticodeAnomalies.InvalidCryptographicSignature;
            }

            if (anyRevoked)
            {
                tamperFlags |= HostAuthenticodeAnomalies.RevokedCert;
            }

            SingleSignatureEvaluation rep = bestSha256 ?? fallbackEval;
            return new CachedCryptoResult(
                BaseTrustTier: ImageSignatureTrustTier.Tampered,
                CryptoAndChainValid: false,
                HasValidTimestamp: rep.HasValidTimestamp,
                TimestampUtc: rep.TimestampUtc,
                VerifiedPublisherOrg: null,
                VerifiedSignerCommonName: null,
                LeafThumbprintSha256: rep.LeafThumbprintSha256,
                RootThumbprintSha256: rep.RootThumbprintSha256,
                DigestAlgorithmOid: rep.DigestAlgorithmOid,
                EligibleForOmahaExemption: false,
                CryptoAnomalies: tamperFlags);
        }

        // Any revoked certificate in the valid signature chain is rejected.
        if (anyRevoked)
        {
            SingleSignatureEvaluation rep = bestValid ?? bestSha256 ?? fallbackEval;
            return new CachedCryptoResult(
                BaseTrustTier: ImageSignatureTrustTier.Revoked,
                CryptoAndChainValid: false,
                HasValidTimestamp: rep.HasValidTimestamp,
                TimestampUtc: rep.TimestampUtc,
                VerifiedPublisherOrg: null,
                VerifiedSignerCommonName: null,
                LeafThumbprintSha256: rep.LeafThumbprintSha256,
                RootThumbprintSha256: rep.RootThumbprintSha256,
                DigestAlgorithmOid: rep.DigestAlgorithmOid,
                EligibleForOmahaExemption: false,
                CryptoAnomalies: HostAuthenticodeAnomalies.RevokedCert);
        }

        // Valid SHA-256 signature (either primary or nested on dual-signed Win11 binaries)!
        if (bestValid is not null)
        {
            string? sanitizedOrg = SanitizeVerifiedPublisherText(bestValid.RawPublisherOrg ?? bestValid.RawCommonName);
            string? sanitizedCn = SanitizeVerifiedPublisherText(bestValid.RawCommonName);
            return new CachedCryptoResult(
                BaseTrustTier: bestValid.TrustTier,
                CryptoAndChainValid: true,
                HasValidTimestamp: bestValid.HasValidTimestamp,
                TimestampUtc: bestValid.TimestampUtc,
                VerifiedPublisherOrg: sanitizedOrg,
                VerifiedSignerCommonName: sanitizedCn,
                LeafThumbprintSha256: bestValid.LeafThumbprintSha256,
                RootThumbprintSha256: bestValid.RootThumbprintSha256,
                DigestAlgorithmOid: bestValid.DigestAlgorithmOid,
                EligibleForOmahaExemption: bestValid.EligibleForOmahaExemption,
                CryptoAnomalies: HostAuthenticodeAnomalies.None,
                ChainThumbprints: bestValid.ChainThumbprints,
                ValidUntilUtc: bestValid.ValidUntilUtc,
                DisallowedSnapshotVersion: disallowedVersion);
        }

        // No valid strong signature: classify exact non-valid reason.
        SingleSignatureEvaluation chosen = bestSha256 ?? fallbackEval;
        HostAuthenticodeAnomalies anomalies = HostAuthenticodeAnomalies.None;
        if (anyWeakOnly || chosen.IsWeakDigest)
        {
            anomalies |= HostAuthenticodeAnomalies.WeakDigestAlgorithm;
        }

        if (chosen.IsExpiredWithoutTimestamp)
        {
            anomalies |= HostAuthenticodeAnomalies.ExpiredWithoutValidTimestamp;
        }

        if (chosen.MissingCodeSigningEku)
        {
            anomalies |= HostAuthenticodeAnomalies.MissingCodeSigningEku;
        }

        if (!chosen.ChainValid)
        {
            anomalies |= HostAuthenticodeAnomalies.UntrustedChain;
        }

        ImageSignatureTrustTier tier = chosen.ChainValid
            ? ImageSignatureTrustTier.Unknown
            : ImageSignatureTrustTier.UntrustedRoot;

        return new CachedCryptoResult(
            BaseTrustTier: tier,
            CryptoAndChainValid: false,
            HasValidTimestamp: chosen.HasValidTimestamp,
            TimestampUtc: chosen.TimestampUtc,
            VerifiedPublisherOrg: null,
            VerifiedSignerCommonName: null,
            LeafThumbprintSha256: chosen.LeafThumbprintSha256,
            RootThumbprintSha256: chosen.RootThumbprintSha256,
            DigestAlgorithmOid: chosen.DigestAlgorithmOid,
            EligibleForOmahaExemption: false,
            CryptoAnomalies: anomalies,
            ChainThumbprints: chosen.ChainThumbprints,
            ValidUntilUtc: chosen.ValidUntilUtc,
            DisallowedSnapshotVersion: disallowedVersion);
    }

    private static List<SignedCms> DecodePrimaryAndNestedSignatures(byte[] pkcs7Der, out bool malformed)
    {
        malformed = false;
        var results = new List<SignedCms>(2);
        var queue = new Queue<(byte[] Der, int Depth)>();
        queue.Enqueue((pkcs7Der, 0));

        while (queue.Count > 0 && results.Count < MaxSignaturesPerBlob)
        {
            (byte[] der, int depth) = queue.Dequeue();
            SignedCms cms;
            try
            {
                cms = new SignedCms();
                cms.Decode(der);
            }
            catch (CryptographicException)
            {
                // Flag malformed at ANY nesting depth so corrupt unsigned-attribute payloads cannot smuggle data.
                malformed = true;
                continue;
            }

            results.Add(cms);
            if (depth >= MaxNestedSignatureDepth)
            {
                continue;
            }

            for (int i = 0; i < cms.SignerInfos.Count; i++)
            {
                SignerInfo signer = cms.SignerInfos[i];
                for (int a = 0; a < signer.UnsignedAttributes.Count; a++)
                {
                    CryptographicAttributeObject attr = signer.UnsignedAttributes[a];
                    if (!string.Equals(attr.Oid?.Value, NestedSignatureOid, StringComparison.Ordinal))
                    {
                        continue;
                    }

                    for (int v = 0; v < attr.Values.Count && results.Count + queue.Count < MaxSignaturesPerBlob; v++)
                    {
                        byte[] nestedDer = attr.Values[v].RawData;
                        if (nestedDer is { Length: > 0 } && nestedDer.Length <= PeStaticInspector.MaxEmbeddedCertBlobBytes)
                        {
                            queue.Enqueue((nestedDer, depth + 1));
                        }
                    }
                }
            }
        }

        return results;
    }

    private bool EvaluateSignedCms(
        SignedCms cms,
        string expectedAuthentihashSha256Hex,
        IReadOnlySet<string> disallowedThumbprints,
        List<SingleSignatureEvaluation> destination)
    {
        if (!string.Equals(cms.ContentInfo.ContentType?.Value, SpcIndirectDataContentOid, StringComparison.Ordinal))
        {
            return true;
        }

        if (!TryParseSpcIndirectDataDigest(cms.ContentInfo.Content, out string digestOid, out string signedDigestHex))
        {
            return true;
        }

        if (cms.SignerInfos.Count == 0)
        {
            return true;
        }

        bool isWeakDigest = string.Equals(digestOid, Md5Oid, StringComparison.Ordinal)
            || string.Equals(digestOid, Sha1Oid, StringComparison.Ordinal);
        bool isSha256 = string.Equals(digestOid, Sha256Oid, StringComparison.Ordinal);
        bool digestMatchesSha256 = isSha256
            && string.Equals(signedDigestHex, expectedAuthentihashSha256Hex, StringComparison.OrdinalIgnoreCase);
        bool digestMismatch = isSha256 && !digestMatchesSha256;

        bool anyAdded = false;
        for (int i = 0; i < cms.SignerInfos.Count; i++)
        {
            SignerInfo signer = cms.SignerInfos[i];
            X509Certificate2? leafCert = signer.Certificate;
            if (leafCert is null)
            {
                continue;
            }

            bool cryptoValid;
            try
            {
                signer.CheckSignature(verifySignatureOnly: true);
                cryptoValid = true;
            }
            catch (CryptographicException)
            {
                cryptoValid = false;
            }

            bool hasValidTimestamp = TryVerifyTimestamp(
                signer,
                cms.Certificates,
                disallowedThumbprints,
                out DateTimeOffset? timestampUtc);

            ValidateSignerChain(
                leafCert,
                cms.Certificates,
                disallowedThumbprints,
                hasValidTimestamp ? timestampUtc : null,
                out bool chainValid,
                out bool isRevoked,
                out bool isExpiredWithoutTimestamp,
                out bool missingCodeSigningEku,
                out string? leafThumbprintSha256,
                out string? rootThumbprintSha256,
                out ImageSignatureTrustTier classifiedTier,
                out string? rawOrg,
                out string? rawCn,
                out bool eligibleForOmaha,
                out List<string>? chainThumbprints);

            DateTimeOffset? validUntilUtc = hasValidTimestamp
                ? null
                : new DateTimeOffset(leafCert.NotAfter.ToUniversalTime(), TimeSpan.Zero);

            destination.Add(new SingleSignatureEvaluation(
                DigestMatchesSha256: digestMatchesSha256,
                DigestMismatch: digestMismatch,
                IsWeakDigest: isWeakDigest,
                CryptoSignatureValid: cryptoValid,
                ChainValid: chainValid,
                IsRevoked: isRevoked,
                IsExpiredWithoutTimestamp: isExpiredWithoutTimestamp,
                MissingCodeSigningEku: missingCodeSigningEku,
                HasValidTimestamp: hasValidTimestamp,
                TimestampUtc: timestampUtc,
                TrustTier: classifiedTier,
                RawPublisherOrg: rawOrg,
                RawCommonName: rawCn,
                LeafThumbprintSha256: leafThumbprintSha256,
                RootThumbprintSha256: rootThumbprintSha256,
                DigestAlgorithmOid: digestOid,
                EligibleForOmahaExemption: eligibleForOmaha,
                ChainThumbprints: chainThumbprints,
                ValidUntilUtc: validUntilUtc));
            anyAdded = true;
        }

        return !anyAdded;
    }

    private static bool TryParseSpcIndirectDataDigest(
        byte[] content,
        out string digestOid,
        out string digestHex)
    {
        digestOid = string.Empty;
        digestHex = string.Empty;
        if (content is not { Length: > 0 })
        {
            return false;
        }

        try
        {
            var reader = new AsnReader(content, AsnEncodingRules.BER);
            AsnReader seq = reader.ReadSequence();
            _ = seq.ReadEncodedValue(); // SpcAttributeTypeAndOptionalValue
            AsnReader digestInfo = seq.ReadSequence();
            AsnReader algId = digestInfo.ReadSequence();
            digestOid = algId.ReadObjectIdentifier();
            byte[] digestBytes = digestInfo.ReadOctetString();
            if (digestBytes.Length == 0)
            {
                return false;
            }

            digestHex = Convert.ToHexStringLower(digestBytes);
            return true;
        }
        catch (AsnContentException)
        {
            return false;
        }
    }

    private bool TryVerifyTimestamp(
        SignerInfo signer,
        X509Certificate2Collection cmsCertificates,
        IReadOnlySet<string> disallowedThumbprints,
        out DateTimeOffset? timestampUtc)
    {
        timestampUtc = null;

        // 1. RFC 3161 timestamp tokens (1.3.6.1.4.1.311.3.3.1).
        byte[] signatureBytes = signer.GetSignature();
        for (int a = 0; a < signer.UnsignedAttributes.Count; a++)
        {
            CryptographicAttributeObject attr = signer.UnsignedAttributes[a];
            if (!string.Equals(attr.Oid?.Value, Rfc3161TimestampOid, StringComparison.Ordinal))
            {
                continue;
            }

            for (int v = 0; v < attr.Values.Count; v++)
            {
                byte[] rawToken = attr.Values[v].RawData;
                if (rawToken is not { Length: > 0 }
                    || !Rfc3161TimestampToken.TryDecode(rawToken, out Rfc3161TimestampToken? token, out _)
                    || token is null)
                {
                    continue;
                }

                X509Certificate2? tsaCert = null;
                try
                {
                    if (!token.VerifySignatureForData(signatureBytes, out tsaCert, extraCandidates: cmsCertificates)
                        || tsaCert is null)
                    {
                        continue;
                    }

                    DateTimeOffset ts = token.TokenInfo.Timestamp;
                    SignedCms tsaCms = token.AsSignedCms();
                    if (ValidateTsaChain(tsaCert, tsaCms.Certificates, disallowedThumbprints, ts))
                    {
                        timestampUtc = ts;
                        return true;
                    }
                }
                catch (CryptographicException)
                {
                }
                finally
                {
                    tsaCert?.Dispose();
                }
            }
        }

        // 2. Legacy PKCS#9 countersignatures (1.2.840.113549.1.9.6).
        for (int c = 0; c < signer.CounterSignerInfos.Count; c++)
        {
            SignerInfo counterSigner = signer.CounterSignerInfos[c];
            X509Certificate2? counterCert = counterSigner.Certificate;
            if (counterCert is null)
            {
                continue;
            }

            try
            {
                counterSigner.CheckSignature(verifySignatureOnly: true);
            }
            catch (CryptographicException)
            {
                continue;
            }

            if (!TryExtractPkcs9SigningTime(counterSigner, out DateTimeOffset counterTime))
            {
                continue;
            }

            if (ValidateTsaChain(counterCert, cmsCertificates, disallowedThumbprints, counterTime))
            {
                timestampUtc = counterTime;
                return true;
            }
        }

        return false;
    }

    private static bool TryExtractPkcs9SigningTime(SignerInfo counterSigner, out DateTimeOffset signingTimeUtc)
    {
        signingTimeUtc = default;
        for (int i = 0; i < counterSigner.SignedAttributes.Count; i++)
        {
            CryptographicAttributeObject attr = counterSigner.SignedAttributes[i];
            if (!string.Equals(attr.Oid?.Value, Pkcs9SigningTimeOid, StringComparison.Ordinal))
            {
                continue;
            }

            for (int v = 0; v < attr.Values.Count; v++)
            {
                byte[] raw = attr.Values[v].RawData;
                if (raw is not { Length: > 0 })
                {
                    continue;
                }

                try
                {
                    var reader = new AsnReader(raw, AsnEncodingRules.BER);
                    Asn1Tag tag = reader.PeekTag();
                    if (tag == Asn1Tag.UtcTime)
                    {
                        signingTimeUtc = reader.ReadUtcTime().ToUniversalTime();
                        return true;
                    }

                    if (tag == Asn1Tag.GeneralizedTime)
                    {
                        signingTimeUtc = reader.ReadGeneralizedTime().ToUniversalTime();
                        return true;
                    }
                }
                catch (AsnContentException)
                {
                }
            }
        }

        return false;
    }

    private bool ValidateTsaChain(
        X509Certificate2 tsaCert,
        X509Certificate2Collection extraCerts,
        IReadOnlySet<string> disallowedThumbprints,
        DateTimeOffset verificationTimeUtc)
    {
        using var chain = new X509Chain();
        var loadedCustomRoots = new List<X509Certificate2>();
        try
        {
            ConfigureOfflineChainPolicy(
                chain,
                extraCerts,
                TimeStampingEkuOid,
                verificationTimeUtc,
                loadedCustomRoots);

            bool built = chain.Build(tsaCert);
            if (IsAnyChainElementDisallowedOrRevoked(chain, disallowedThumbprints))
            {
                return false;
            }

            return built && !HasDisqualifyingChainErrors(chain, out _, out _, out _);
        }
        catch (CryptographicException)
        {
            return false;
        }
        finally
        {
            for (int i = 0; i < loadedCustomRoots.Count; i++)
            {
                loadedCustomRoots[i].Dispose();
            }
        }
    }

    private void ValidateSignerChain(
        X509Certificate2 leafCert,
        X509Certificate2Collection extraCerts,
        IReadOnlySet<string> disallowedThumbprints,
        DateTimeOffset? trustedTimestampUtc,
        out bool chainValid,
        out bool isRevoked,
        out bool isExpiredWithoutTimestamp,
        out bool missingCodeSigningEku,
        out string? leafThumbprintSha256,
        out string? rootThumbprintSha256,
        out ImageSignatureTrustTier classifiedTier,
        out string? rawOrg,
        out string? rawCn,
        out bool eligibleForOmaha,
        out List<string>? chainThumbprints)
    {
        chainValid = false;
        isRevoked = false;
        isExpiredWithoutTimestamp = false;
        missingCodeSigningEku = false;
        leafThumbprintSha256 = leafCert.GetCertHashString(HashAlgorithmName.SHA256);
        rootThumbprintSha256 = null;
        classifiedTier = ImageSignatureTrustTier.UntrustedRoot;
        rawOrg = ExtractDistinguishedNameAttribute(leafCert.SubjectName.Name, "O");
        rawCn = ExtractDistinguishedNameAttribute(leafCert.SubjectName.Name, "CN");
        eligibleForOmaha = false;
        chainThumbprints = null;

        using var chain = new X509Chain();
        var loadedCustomRoots = new List<X509Certificate2>();
        try
        {
            ConfigureOfflineChainPolicy(
                chain,
                extraCerts,
                CodeSigningEkuOid,
                trustedTimestampUtc,
                loadedCustomRoots);

            bool built = chain.Build(leafCert);
            if (chain.ChainElements.Count > 0)
            {
                chainThumbprints = new List<string>(chain.ChainElements.Count * 2);
                for (int i = 0; i < chain.ChainElements.Count; i++)
                {
                    X509Certificate2 elemCert = chain.ChainElements[i].Certificate;
                    string sha256 = elemCert.GetCertHashString(HashAlgorithmName.SHA256);
                    if (!string.IsNullOrEmpty(sha256))
                    {
                        chainThumbprints.Add(sha256);
                    }

                    if (!string.IsNullOrEmpty(elemCert.Thumbprint))
                    {
                        chainThumbprints.Add(elemCert.Thumbprint);
                    }
                }

                X509Certificate2 rootCert = chain.ChainElements[^1].Certificate;
                rootThumbprintSha256 = rootCert.GetCertHashString(HashAlgorithmName.SHA256);
            }

            isRevoked = IsAnyChainElementDisallowedOrRevoked(chain, disallowedThumbprints);
            bool hasErrors = HasDisqualifyingChainErrors(
                chain,
                out bool chainRevoked,
                out bool notTimeValid,
                out bool invalidUsage);
            isRevoked |= chainRevoked;
            isExpiredWithoutTimestamp = notTimeValid && !trustedTimestampUtc.HasValue;
            missingCodeSigningEku = invalidUsage || !HasCodeSigningEku(leafCert);

            if (isRevoked)
            {
                classifiedTier = ImageSignatureTrustTier.Revoked;
                return;
            }

            if (built && !hasErrors && !missingCodeSigningEku && !isExpiredWithoutTimestamp)
            {
                chainValid = true;
                classifiedTier = ClassifyTrustedPublisherTier(leafCert, chain, rawOrg, rawCn, rootThumbprintSha256);
                eligibleForOmaha = IsOmahaExemptPublisher(rawOrg, rootThumbprintSha256);
            }
        }
        catch (CryptographicException)
        {
            chainValid = false;
        }
        finally
        {
            for (int i = 0; i < loadedCustomRoots.Count; i++)
            {
                loadedCustomRoots[i].Dispose();
            }
        }
    }

    private void ConfigureOfflineChainPolicy(
        X509Chain chain,
        X509Certificate2Collection extraCerts,
        string ekuOid,
        DateTimeOffset? verificationTimeUtc,
        List<X509Certificate2> loadedCustomRoots)
    {
        X509ChainPolicy policy = chain.ChainPolicy;
        policy.RevocationMode = X509RevocationMode.Offline;
        policy.RevocationFlag = X509RevocationFlag.ExcludeRoot;
        policy.UrlRetrievalTimeout = TimeSpan.Zero;
        policy.DisableCertificateDownloads = true;
        policy.VerificationFlags =
            X509VerificationFlags.IgnoreCertificateAuthorityRevocationUnknown
            | X509VerificationFlags.IgnoreEndRevocationUnknown
            | X509VerificationFlags.IgnoreCtlSignerRevocationUnknown
            | X509VerificationFlags.IgnoreRootRevocationUnknown;
        policy.ApplicationPolicy.Add(new Oid(ekuOid));

        if (verificationTimeUtc.HasValue)
        {
            policy.VerificationTime = verificationTimeUtc.Value.UtcDateTime;
        }

        if (extraCerts is { Count: > 0 })
        {
            policy.ExtraStore.AddRange(extraCerts);
        }

        if (_testCustomTrustRootsDer is { Count: > 0 })
        {
            policy.TrustMode = X509ChainTrustMode.CustomRootTrust;
            for (int i = 0; i < _testCustomTrustRootsDer.Count; i++)
            {
                X509Certificate2 root = X509CertificateLoader.LoadCertificate(_testCustomTrustRootsDer[i]);
                loadedCustomRoots.Add(root);
                policy.CustomTrustStore.Add(root);
            }
        }
        else
        {
            policy.TrustMode = X509ChainTrustMode.System;
        }
    }

    private static bool IsAnyChainElementDisallowedOrRevoked(
        X509Chain chain,
        IReadOnlySet<string> disallowedThumbprints)
    {
        for (int i = 0; i < chain.ChainElements.Count; i++)
        {
            X509ChainElement elem = chain.ChainElements[i];
            X509Certificate2 cert = elem.Certificate;

            if (disallowedThumbprints.Count > 0)
            {
                string sha256 = cert.GetCertHashString(HashAlgorithmName.SHA256);
                if (disallowedThumbprints.Contains(sha256)
                    || (!string.IsNullOrEmpty(cert.Thumbprint) && disallowedThumbprints.Contains(cert.Thumbprint)))
                {
                    return true;
                }
            }

            for (int s = 0; s < elem.ChainElementStatus.Length; s++)
            {
                if ((elem.ChainElementStatus[s].Status & (X509ChainStatusFlags.Revoked | X509ChainStatusFlags.ExplicitDistrust)) != 0)
                {
                    return true;
                }
            }
        }

        return false;
    }

    private static bool HasDisqualifyingChainErrors(
        X509Chain chain,
        out bool revoked,
        out bool notTimeValid,
        out bool invalidUsage)
    {
        revoked = false;
        notTimeValid = false;
        invalidUsage = false;
        bool anyOtherError = false;

        for (int i = 0; i < chain.ChainStatus.Length; i++)
        {
            X509ChainStatusFlags status = chain.ChainStatus[i].Status;
            if (status == X509ChainStatusFlags.NoError)
            {
                continue;
            }

            // Offline mode legitimately produces RevocationStatusUnknown / OfflineRevocation when CRLs aren't cached.
            X509ChainStatusFlags filtered = status
                & ~X509ChainStatusFlags.RevocationStatusUnknown
                & ~X509ChainStatusFlags.OfflineRevocation;
            if (filtered == X509ChainStatusFlags.NoError)
            {
                continue;
            }

            if ((filtered & (X509ChainStatusFlags.Revoked | X509ChainStatusFlags.ExplicitDistrust)) != 0)
            {
                revoked = true;
            }

            if ((filtered & X509ChainStatusFlags.NotTimeValid) != 0)
            {
                notTimeValid = true;
            }

            if ((filtered & X509ChainStatusFlags.NotValidForUsage) != 0)
            {
                invalidUsage = true;
            }

            if ((filtered & ~(X509ChainStatusFlags.Revoked | X509ChainStatusFlags.ExplicitDistrust | X509ChainStatusFlags.NotTimeValid | X509ChainStatusFlags.NotValidForUsage)) != 0)
            {
                anyOtherError = true;
            }
        }

        return revoked || notTimeValid || invalidUsage || anyOtherError;
    }

    private static bool HasCodeSigningEku(X509Certificate2 cert)
    {
        for (int i = 0; i < cert.Extensions.Count; i++)
        {
            if (cert.Extensions[i] is X509EnhancedKeyUsageExtension ekuExt)
            {
                for (int j = 0; j < ekuExt.EnhancedKeyUsages.Count; j++)
                {
                    if (string.Equals(ekuExt.EnhancedKeyUsages[j].Value, CodeSigningEkuOid, StringComparison.Ordinal))
                    {
                        return true;
                    }
                }
            }
        }

        // Code-signing certificates MUST explicitly carry the Code Signing EKU.
        return false;
    }

    private static bool IsOfficialMicrosoftRootCa(string? rootThumbprintSha256) =>
        !string.IsNullOrWhiteSpace(rootThumbprintSha256)
        && s_microsoftRootCaSha256Thumbprints.Contains(rootThumbprintSha256);

    private static ImageSignatureTrustTier ClassifyTrustedPublisherTier(
        X509Certificate2 leafCert,
        X509Chain chain,
        string? rawOrg,
        string? rawCn,
        string? rootThumbprintSha256)
    {
        // Pin MicrosoftOs / MicrosoftApp strictly to official Microsoft Root CAs so non-Microsoft
        // enterprise/MITM roots issuing O=Microsoft Corporation cannot elevate above TrustedVendor.
        bool isMicrosoftOrg = string.Equals(rawOrg, "Microsoft Corporation", StringComparison.OrdinalIgnoreCase)
            && IsOfficialMicrosoftRootCa(rootThumbprintSha256);
        if (isMicrosoftOrg)
        {
            bool hasWindowsOsEku = CertificateHasAnyEku(
                leafCert,
                WindowsSystemComponentVerificationOid,
                ProtectedProcessLightVerificationOid,
                WindowsTcbComponentOid,
                ProtectedProcessVerificationOid);

            bool hasMicrosoftWindowsSubject = !string.IsNullOrWhiteSpace(rawCn)
                && rawCn.StartsWith("Microsoft Windows", StringComparison.OrdinalIgnoreCase);

            bool hasWindowsProductionIssuer = false;
            for (int i = 1; i < chain.ChainElements.Count; i++)
            {
                string? elemCn = ExtractDistinguishedNameAttribute(
                    chain.ChainElements[i].Certificate.SubjectName.Name,
                    "CN");
                if (!string.IsNullOrWhiteSpace(elemCn)
                    && elemCn.Contains("Microsoft Windows Production PCA", StringComparison.OrdinalIgnoreCase))
                {
                    hasWindowsProductionIssuer = true;
                    break;
                }
            }

            if (hasWindowsOsEku || hasMicrosoftWindowsSubject || hasWindowsProductionIssuer)
            {
                return ImageSignatureTrustTier.MicrosoftOs;
            }

            return ImageSignatureTrustTier.MicrosoftApp;
        }

        return ImageSignatureTrustTier.TrustedVendor;
    }

    private static bool CertificateHasAnyEku(X509Certificate2 cert, params ReadOnlySpan<string> targetOids)
    {
        for (int i = 0; i < cert.Extensions.Count; i++)
        {
            if (cert.Extensions[i] is X509EnhancedKeyUsageExtension ekuExt)
            {
                for (int j = 0; j < ekuExt.EnhancedKeyUsages.Count; j++)
                {
                    string? oidVal = ekuExt.EnhancedKeyUsages[j].Value;
                    for (int k = 0; k < targetOids.Length; k++)
                    {
                        if (string.Equals(oidVal, targetOids[k], StringComparison.Ordinal))
                        {
                            return true;
                        }
                    }
                }
            }
        }

        return false;
    }

    private static bool IsOmahaExemptPublisher(string? rawOrg, string? rootThumbprintSha256)
    {
        if (string.IsNullOrWhiteSpace(rawOrg))
        {
            return false;
        }

        string trimmed = rawOrg.Trim();
        if (string.Equals(trimmed, "Google LLC", StringComparison.OrdinalIgnoreCase)
            || string.Equals(trimmed, "Google Inc", StringComparison.OrdinalIgnoreCase)
            || string.Equals(trimmed, "Google Inc.", StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        return string.Equals(trimmed, "Microsoft Corporation", StringComparison.OrdinalIgnoreCase)
            && IsOfficialMicrosoftRootCa(rootThumbprintSha256);
    }

    private static string? ExtractDistinguishedNameAttribute(string? rawDn, string attributeKey)
    {
        if (string.IsNullOrWhiteSpace(rawDn))
        {
            return null;
        }

        string prefix = attributeKey + "=";
        bool inQuotes = false;
        int start = 0;

        for (int i = 0; i <= rawDn.Length; i++)
        {
            bool atEnd = i == rawDn.Length;
            if (!atEnd && rawDn[i] == '"')
            {
                inQuotes = !inQuotes;
                continue;
            }

            if (atEnd || (rawDn[i] == ',' && !inQuotes))
            {
                string segment = rawDn[start..i].Trim();
                if (segment.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
                {
                    string val = segment[prefix.Length..].Trim().Trim('"');
                    if (!string.IsNullOrWhiteSpace(val))
                    {
                        return val;
                    }
                }

                start = i + 1;
            }
        }

        return null;
    }

    private static bool HasTamperAnomaly(HostAuthenticodeAnomalies anomalies) =>
        (anomalies & (HostAuthenticodeAnomalies.SignatureHashMismatch
            | HostAuthenticodeAnomalies.InvalidCryptographicSignature
            | HostAuthenticodeAnomalies.CertPaddingAnomaly
            | HostAuthenticodeAnomalies.UnverifiedTrailingOverlay
            | HostAuthenticodeAnomalies.MalformedEmbeddedCertTable
            | HostAuthenticodeAnomalies.ToctouMismatch)) != 0;

    private bool IsL2EntryStale(CachedCryptoResult cached)
    {
        if (cached.ValidUntilUtc.HasValue && DateTimeOffset.UtcNow > cached.ValidUntilUtc.Value)
        {
            return true;
        }

        (IReadOnlySet<string> disallowed, long version) = GetDisallowedThumbprintsSnapshotWithVersion();
        if (_disallowedThumbprintsOverride is null && cached.DisallowedSnapshotVersion == version)
        {
            return false;
        }

        if (cached.ChainThumbprints is { Count: > 0 } && disallowed.Count > 0)
        {
            for (int i = 0; i < cached.ChainThumbprints.Count; i++)
            {
                if (disallowed.Contains(cached.ChainThumbprints[i]))
                {
                    return true;
                }
            }
        }

        return _disallowedThumbprintsOverride is not null && disallowed.Count > 0;
    }

    private (IReadOnlySet<string> Thumbprints, long Version) GetDisallowedThumbprintsSnapshotWithVersion()
    {
        if (_disallowedThumbprintsOverride is not null)
        {
            return (_disallowedThumbprintsOverride(), 0L);
        }

        long now = Stopwatch.GetTimestamp();
        lock (_disallowedLock)
        {
            if (_lastDisallowedRefreshTimestamp != 0
                && Stopwatch.GetElapsedTime(_lastDisallowedRefreshTimestamp, now) < s_disallowedStoreRefreshInterval)
            {
                return (_cachedDisallowedThumbprints, _disallowedSnapshotVersion);
            }

            var refreshed = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            try
            {
                using var store = new X509Store(StoreName.Disallowed, StoreLocation.LocalMachine);
                store.Open(OpenFlags.ReadOnly);
                foreach (X509Certificate2 cert in store.Certificates)
                {
                    try
                    {
                        string sha256 = cert.GetCertHashString(HashAlgorithmName.SHA256);
                        if (!string.IsNullOrEmpty(sha256))
                        {
                            _ = refreshed.Add(sha256);
                        }

                        if (!string.IsNullOrEmpty(cert.Thumbprint))
                        {
                            _ = refreshed.Add(cert.Thumbprint);
                        }
                    }
                    finally
                    {
                        cert.Dispose();
                    }
                }
            }
            catch (CryptographicException)
            {
                // Clean OS installations may not have created LocalMachine\Disallowed yet.
            }

            if (!_cachedDisallowedThumbprints.SetEquals(refreshed))
            {
                _disallowedSnapshotVersion++;
            }

            _cachedDisallowedThumbprints = refreshed;
            _lastDisallowedRefreshTimestamp = now;
            return (_cachedDisallowedThumbprints, _disallowedSnapshotVersion);
        }
    }

    private CachedCryptoResult? TryGetL2(L2CacheKey key)
    {
        lock (_cacheLock)
        {
            if (!_l2Map.TryGetValue(key, out LinkedListNode<L2CacheEntry>? node))
            {
                return null;
            }

            _l2Order.Remove(node);
            _l2Order.AddFirst(node);
            return node.Value.Value;
        }
    }

    private void PutL2(L2CacheKey key, CachedCryptoResult value)
    {
        lock (_cacheLock)
        {
            if (_l2Map.TryGetValue(key, out LinkedListNode<L2CacheEntry>? existing))
            {
                existing.Value = new L2CacheEntry(key, value);
                _l2Order.Remove(existing);
                _l2Order.AddFirst(existing);
                return;
            }

            var node = new LinkedListNode<L2CacheEntry>(new L2CacheEntry(key, value));
            _l2Order.AddFirst(node);
            _l2Map[key] = node;

            while (_l2Map.Count > MaxL2CacheEntries && _l2Order.Last is LinkedListNode<L2CacheEntry> tail)
            {
                _l2Order.RemoveLast();
                _ = _l2Map.Remove(tail.Value.Key);
            }
        }
    }

    private byte[]? TryGetCertBlob(string certBlobSha256Hex)
    {
        lock (_certBlobLock)
        {
            if (!_certBlobMap.TryGetValue(certBlobSha256Hex, out LinkedListNode<CertBlobCacheEntry>? node))
            {
                return null;
            }

            _certBlobOrder.Remove(node);
            _certBlobOrder.AddFirst(node);
            return node.Value.DerBytes;
        }
    }

    private void StoreCertBlob(string certBlobSha256Hex, byte[] derBytes)
    {
        if (derBytes.Length > PeStaticInspector.MaxEmbeddedCertBlobBytes)
        {
            return;
        }

        lock (_certBlobLock)
        {
            if (_certBlobMap.TryGetValue(certBlobSha256Hex, out LinkedListNode<CertBlobCacheEntry>? existing))
            {
                _certBlobOrder.Remove(existing);
                _certBlobOrder.AddFirst(existing);
                return;
            }

            var node = new LinkedListNode<CertBlobCacheEntry>(new CertBlobCacheEntry(certBlobSha256Hex, derBytes));
            _certBlobOrder.AddFirst(node);
            _certBlobMap[certBlobSha256Hex] = node;
            _certBlobTotalBytes += derBytes.Length;

            while ((_certBlobMap.Count > MaxCertBlobCacheEntries || _certBlobTotalBytes > MaxCertBlobCacheTotalBytes)
                && _certBlobOrder.Last is LinkedListNode<CertBlobCacheEntry> tail)
            {
                _certBlobOrder.RemoveLast();
                _ = _certBlobMap.Remove(tail.Value.CertBlobSha256Hex);
                _certBlobTotalBytes = Math.Max(0L, _certBlobTotalBytes - tail.Value.DerBytes.Length);
            }
        }
    }
}
