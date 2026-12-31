using System.Diagnostics.CodeAnalysis;
using Sandvisor.Core.StaticAnalysis;

namespace Sandvisor.Core.Models;

/// <summary>
/// Distinguishes a main process executable from a loaded DLL module or kernel driver
/// when performing image inspection and signature verification.
/// </summary>
public enum GuestImageKind : byte
{
    ProcessExe = 0,
    LoadedModule = 1,
    KernelDriver = 2,
}

/// <summary>
/// Host-verified Authenticode trust classification for a PE executable image.
/// Computed exclusively on the Host from raw PE Authentihash + PKCS#7 material,
/// never trusting Guest certificate stores or Guest-reported trust flags.
/// </summary>
public enum ImageSignatureTrustTier : byte
{
    Unknown = 0,
    [SuppressMessage("Naming", "CA1720:Identifier contains type name", Justification = "Domain Authenticode signature trust tier matching specification.")]
    Unsigned = 1,
    MicrosoftOs = 2,
    MicrosoftApp = 3,
    TrustedVendor = 4,
    UntrustedRoot = 5,
    Revoked = 6,
    Tampered = 7,
}

/// <summary>
/// Compact static runtime / installer classification derived strictly from bounded PE header,
/// version resource, and overlay header checks.
/// </summary>
public enum PeInstallerRuntimeMarker : byte
{
    None = 0,
    Nsis = 1,
    Inno = 2,
    Wix = 3,
    Squirrel = 4,
    Go = 5,
    DotNet = 6,
}

/// <summary>
/// 3-state anti-TOCTOU comparison between a live process's <c>PEB-&gt;ImageBaseAddress</c>
/// PE header and its on-disk PE header.
/// </summary>
public enum GuestImageHeaderMatchState : byte
{
    NotChecked = 0,
    LiveHeaderMatched = 1,
    ToctouMismatch = 2,
    PostExitOrPplSkipped = 3,
}

/// <summary>
/// Static PE layout and Authenticode certificate table findings observed during bounded inspection.
/// </summary>
[Flags]
public enum PeStaticAnomalies : uint
{
    None = 0,
    [SuppressMessage("Naming", "CA1720:Identifier contains type name", Justification = "Domain Authenticode signature state matching specification.")]
    Unsigned = 1u << 0,
    NotPe = 1u << 1,
    CertPaddingAnomaly = 1u << 2,
    UnverifiedTrailingOverlay = 1u << 3,
    MalformedEmbeddedCertTable = 1u << 4,
    OversizedDigestSkipped = 1u << 5,
    OversizedCertBlobSkipped = 1u << 6,
    HasValidOmahaTag = 1u << 7,
    InspectionReadFailed = 1u << 8,
}

/// <summary>
/// Host-side cryptographic and policy verification anomaly flags for a PE image signature.
/// </summary>
[Flags]
public enum HostAuthenticodeAnomalies : uint
{
    None = 0,
    SignatureHashMismatch = 1u << 0,
    RevokedCert = 1u << 1,
    CertPaddingAnomaly = 1u << 2,
    UnverifiedTrailingOverlay = 1u << 3,
    MalformedEmbeddedCertTable = 1u << 4,
    ToctouMismatch = 1u << 5,
    WeakDigestAlgorithm = 1u << 6,
    OversizedDigestSkipped = 1u << 7,
    ExpiredWithoutValidTimestamp = 1u << 8,
    MissingCodeSigningEku = 1u << 9,
    UntrustedChain = 1u << 10,
    InvalidCryptographicSignature = 1u << 11,
}

/// <summary>
/// Shared bitmasks over <see cref="HostAuthenticodeAnomalies"/> separating real tamper/trust failures
/// from non-security resource-budget flags such as <see cref="HostAuthenticodeAnomalies.OversizedDigestSkipped"/>.
/// </summary>
public static class HostAuthenticodeAnomalyMasks
{
    public const HostAuthenticodeAnomalies TamperMask =
        HostAuthenticodeAnomalies.SignatureHashMismatch
        | HostAuthenticodeAnomalies.InvalidCryptographicSignature
        | HostAuthenticodeAnomalies.CertPaddingAnomaly
        | HostAuthenticodeAnomalies.UnverifiedTrailingOverlay
        | HostAuthenticodeAnomalies.MalformedEmbeddedCertTable;

    public const HostAuthenticodeAnomalies SecuritySignificantMask =
        TamperMask
        | HostAuthenticodeAnomalies.ToctouMismatch
        | HostAuthenticodeAnomalies.RevokedCert
        | HostAuthenticodeAnomalies.UntrustedChain;

    /// <summary>
    /// Decimal integer literal equal to <see cref="SecuritySignificantMask"/> (0x0C3F = 3135) for SQLite bitmask queries.
    /// </summary>
    public const uint SecuritySignificantMaskValue = (uint)SecuritySignificantMask;
}

/// <summary>
/// Compact PE header identity triplet used to verify live mapped image headers against disk headers.
/// </summary>
public readonly record struct PeHeaderIdentity(
    uint TimeDateStamp,
    uint SizeOfImage,
    uint CheckSum);

/// <summary>
/// Bounded static version metadata and installer/runtime marker extracted from a PE image.
/// </summary>
public sealed record PeStaticVersionProfile(
    string? CompanyName = null,
    string? ProductName = null,
    string? OriginalFileName = null,
    PeInstallerRuntimeMarker Marker = PeInstallerRuntimeMarker.None);

/// <summary>
/// Result of pure-managed bounded static PE inspection (<see cref="Sandvisor.Core.Interop.PeStaticInspector"/>).
/// </summary>
public sealed record PeStaticInspectionResult(
    bool IsPe,
    bool HasEmbeddedSignature,
    long FileSizeBytes,
    long BytesHashed,
    PeHeaderIdentity HeaderIdentity,
    PeStaticAnomalies Flags,
    string? AuthentihashSha256Hex,
    string? CertBlobSha256Hex,
    byte[]? EmbeddedPkcs7Der,
    PeStaticVersionProfile VersionProfile)
{
    public bool IsUnsigned => (Flags & PeStaticAnomalies.Unsigned) != 0;

    public bool HasValidOmahaTag => (Flags & PeStaticAnomalies.HasValidOmahaTag) != 0;

    public bool HasCertPaddingAnomaly => (Flags & PeStaticAnomalies.CertPaddingAnomaly) != 0;

    public bool HasUnverifiedTrailingOverlay => (Flags & PeStaticAnomalies.UnverifiedTrailingOverlay) != 0;

    public bool HasMalformedEmbeddedCertTable => (Flags & PeStaticAnomalies.MalformedEmbeddedCertTable) != 0;

    public bool IsOversizedDigestSkipped => (Flags & PeStaticAnomalies.OversizedDigestSkipped) != 0;

    public bool IsOversizedCertBlobSkipped => (Flags & PeStaticAnomalies.OversizedCertBlobSkipped) != 0;
}

/// <summary>
/// Binary-only SVE2 Tag 7 payload event emitted by <c>Sandvisor.GuestAgent</c> for each tracked image.
/// Tag 7 binary layout is frozen for <c>.vmrs</c> compatibility; trailing fields (<see cref="ImageKind"/>,
/// <see cref="StaticStructuralAnomalies"/>, <see cref="StaticCapabilityBits"/>) travel in additive SVE2 Tag 12.
/// <see cref="MismatchedLiveHeader"/> travels in Tag 14 and is only set for a mismatch with the header on disk.
/// Never serialized over legacy JSON polling.
/// </summary>
public sealed record GuestProcessImageSignatureEvent(
    int ProcessId,
    ulong ProcessStartKey,
    string ImagePath,
    long FileSizeBytes,
    uint TimeDateStamp,
    uint SizeOfImage,
    uint CheckSum,
    GuestImageHeaderMatchState LiveHeaderState,
    PeStaticAnomalies StaticFlags,
    PeInstallerRuntimeMarker Marker,
    string? AuthentihashSha256Hex,
    string? CertBlobSha256Hex,
    byte[]? EmbeddedPkcs7Der,
    string? CompanyName,
    string? ProductName,
    string? OriginalFileName,
    DateTimeOffset ObservedAtUtc,
    GuestImageKind ImageKind = GuestImageKind.ProcessExe,
    StaticStructuralAnomalies StaticStructuralAnomalies = StaticStructuralAnomalies.None,
    StaticCapabilityBits StaticCapabilityBits = StaticCapabilityBits.None,
    byte ArchitectureCode = 0,
    ushort MaxEntropyCenti = 0,
    ushort ImportCount = 0,
    byte StaticMetricsFlags = 0,
    PeHeaderIdentity? MismatchedLiveHeader = null);

/// <summary>
/// Result of independent Host-side Authenticode PKCS#7, digest, timestamp, chain, and revocation verification.
/// </summary>
public sealed record HostAuthenticodeVerificationResult(
    ImageSignatureTrustTier TrustTier,
    bool SignatureValid,
    bool HasValidTimestamp,
    DateTimeOffset? TimestampUtc,
    string? VerifiedPublisherOrg,
    string? VerifiedSignerCommonName,
    string? LeafThumbprintSha256,
    string? RootThumbprintSha256,
    string? AuthentihashSha256Hex,
    string? CertBlobSha256Hex,
    string? DigestAlgorithmOid,
    bool OmahaTagExempted,
    HostAuthenticodeAnomalies Anomalies,
    PeInstallerRuntimeMarker Marker = PeInstallerRuntimeMarker.None,
    string? VersionCompanyName = null,
    string? VersionProductName = null,
    string? VersionOriginalFileName = null);

/// <summary>
/// Input captured on the Host from a caller-impersonated pinned non-reparse handle/stream
/// before or during file delivery into a sandbox.
/// </summary>
public sealed record PreVerifiedLaunchFileInput(
    string GuestPath,
    long FileSizeBytes,
    PeStaticInspectionResult Inspection,
    bool IsWritableCopy,
    StaticCapabilityProfile? StaticProfile = null);

/// <summary>
/// Pre-Slice-0 host-verified launch file trust record seeded into a sandbox's <c>ProcessTrustTable</c>
/// before <c>RunningSandboxInfo</c> is returned to the caller.
/// </summary>
public sealed record PreVerifiedLaunchFileSignature(
    string GuestPath,
    long ExpectedSizeBytes,
    string? ExpectedAuthentihashSha256Hex,
    bool IsWritableCopy,
    HostAuthenticodeVerificationResult VerificationResult,
    DateTimeOffset VerifiedAtUtc,
    StaticCapabilityProfile? StaticProfile = null);
