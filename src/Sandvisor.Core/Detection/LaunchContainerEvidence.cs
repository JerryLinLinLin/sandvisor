namespace Sandvisor.Core.Detection;

public enum LaunchContainerKind
{
    Unknown,
    Zip,
    OfficeOpenXml,
    Pdf,
}

public enum LaunchContainerStatus
{
    Unavailable,
    MetadataOnly,
    MissingMetadata,
    Malformed,
    LimitExceeded,
    Unsupported,
}

/// <summary>
/// Untrusted guest observations about one complete copy buffer. ZIP flags describe
/// directory names and declared encryption only. Null means no observation.
/// These fields never establish content validity, safety, or execution.
/// </summary>
public sealed record LaunchContainerEvidence(
    LaunchContainerKind Kind,
    LaunchContainerStatus Status,
    int? EntryCount = null,
    bool? HasNestedArchive = null,
    bool? HasMacroProject = null,
    bool? HasEncryptedEntry = null)
{
    public const int MaxInputBytes = 1024 * 1024;
    public const int MaxEntries = 256;
}
