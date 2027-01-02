using System.Text.Json.Serialization;

namespace Sandvisor.Core.Models;

public enum TelemetrySource
{
    LiveKernel = 0,
    HostNetwork = 1,
    DiskDiff = 2,
    HostAudit = 3,
    UserApiHook = 4,
}

public enum TelemetryPageTab
{
    ProcessTree = 0,
    Artifacts = 1,
    Files = 2,
    Registry = 3,
    Network = 4,
    Api = 5,
    SecuritySignals = 6,
}

public static class TelemetryCursorDirections
{
    public const string Next = "next";
    public const string Previous = "prev";
}

public enum TelemetryTrustLevel
{
    HostVerified = 0,
    GuestReported = 1,
}

public enum TelemetrySignalSeverity
{
    Info = 0,
    Low = 1,
    Medium = 2,
    High = 3,
    Critical = 4,
}

public sealed record TelemetryStaticCapabilityDto(
    string CapabilityId,
    string Namespace,
    string Title,
    IReadOnlyList<string> AttckIds,
    bool IsHighSpecificityMalicious = false);

public sealed record TelemetryStaticProfileDto(
    string SignatureTrustTier,
    bool SignatureValid,
    string? VerifiedPublisherOrg = null,
    uint SignatureAnomalies = 0,
    bool IsLolBin = false,
    bool IsMixedTrustLineage = false,
    string? InstallerMarker = null,
    string? FormatKind = null,
    string? Architecture = null,
    long FileSizeBytes = 0,
    double MaxEntropy = 0,
    long OverlaySizeBytes = 0,
    double? OverlayEntropy = null,
    int ImportCount = 0,
    int ExportCount = 0,
    string? ImphashMd5 = null,
    string? PackerOrRuntimeTag = null,
    uint StructuralFlags = 0,
    ulong CapabilityBits = 0,
    IReadOnlyList<TelemetryStaticCapabilityDto>? Capabilities = null,
    IReadOnlyList<string>? AttckIds = null,
    string? Sha256 = null,
    int SourceKind = 0);

/// <param name="IsStartPending">
/// The guest agent knows the process, but the kernel has not reported its start yet. Until then the parent is the one
/// that the process names, which a program can forge, and the creator is unknown.
/// </param>
public sealed record TelemetryProcessRecord(
    int ProcessId,
    int ParentProcessId,
    string ImageName,
    string? ImagePath,
    string? CommandLine,
    DateTimeOffset StartedAtUtc,
    DateTimeOffset? ExitedAtUtc = null,
    int? ExitCode = null,
    bool IsAlive = true,
    bool IsTrackedRoot = false,
    TelemetrySource Source = TelemetrySource.LiveKernel,
    ulong ProcessStartKey = 0,
    ulong ParentProcessStartKey = 0,
    int CreatorProcessId = 0,
    string? CreationMethod = null,
    int BootSeq = 1,
    TelemetryStaticProfileDto? StaticProfile = null,
    bool IsStartPending = false);

public sealed record TelemetryArtifactRecord(
    string ItemKey,
    string FileName,
    string NormalizedPath,
    string InitialAction,
    long FirstSequence,
    long LatestSequence,
    DateTimeOffset LastWriteUtc,
    long SizeBytes,
    string? Sha256,
    string? ProcessName,
    int ProcessId,
    bool CanExtract,
    TelemetrySource Source,
    bool IsFromDiskScan,
    TelemetryStaticProfileDto? StaticProfile = null);

public sealed record TelemetryFileEvent(
    long Sequence,
    DateTimeOffset TimestampUtc,
    string Action,
    string Path,
    string? ProcessName,
    int ProcessId,
    long SizeBytes = 0,
    string? Sha256 = null,
    bool CanExtract = false,
    TelemetrySource Source = TelemetrySource.LiveKernel,
    string? OldPath = null,
    ulong ProcessStartKey = 0);

public sealed record TelemetryRegistryEvent(
    long Sequence,
    DateTimeOffset TimestampUtc,
    string Action,
    string KeyPath,
    string? ValueName,
    string? ValueData,
    string? ProcessName,
    int ProcessId,
    bool IsPersistence = false,
    TelemetrySource Source = TelemetrySource.LiveKernel,
    ulong ProcessStartKey = 0,
    long DataSizeBytes = 0);

public sealed record TelemetryNetworkEvent(
    long Sequence,
    DateTimeOffset TimestampUtc,
    string Protocol,
    string RemoteEndpoint,
    string? DomainName,
    ushort RemotePort,
    string? ProcessName,
    int ProcessId,
    bool IsBlocked = false,
    long BytesSent = 0,
    TelemetrySource Source = TelemetrySource.LiveKernel,
    ulong ProcessStartKey = 0,
    ushort SourcePort = 0,
    ushort DnsQueryType = 0,
    int DnsStatus = 0,
    string? Outcome = null);

/// <summary>
/// Detection-only structured ETW event categories transmitted via SVE2 Tag 10.
/// </summary>
public enum TelemetryStructuredEtwKind : byte
{
    DnsQuery = 1,
    WmiQuery = 2,
    WmiExec = 3,
    WmiSubscription = 4,
    NamedPipe = 5,
    ModuleLoad = 6,
    TaskEvent = 7,
    ServiceEvent = 8,
    ProcessAccess = 9,
    ThreadContext = 10,
    ProcessTerminate = 11,
    SymbolicLink = 12,
    LoadImageNotify = 13,
    BitsTransfer = 14,
    BitsNotify = 15,
    TcpBind = 16,
    TcpConnectFail = 17,
}

/// <summary>
/// Compact detection-only structured ETW record (SVE2 Tag 10) for high-ROI ETW-Only
/// visibility without expanding raw SQLite tables.
/// </summary>
public sealed record TelemetryStructuredEtwEvent(
    long Sequence,
    DateTimeOffset TimestampUtc,
    TelemetryStructuredEtwKind Kind,
    int ProcessId,
    ulong ProcessStartKey,
    string? ProcessName,
    string? Action,
    string? Target,
    string? Detail,
    string? Extra = null,
    int TargetProcessId = 0,
    ulong TargetProcessStartKey = 0,
    uint Flags = 0,
    ushort AuxPort = 0,
    byte SignatureLevel = 0,
    byte SignatureType = 0);

/// <summary>
/// Detection-only script and AMSI buffer categories transmitted via SVE2 Tag 11
/// outside the 64 KiB string table.
/// </summary>
public enum TelemetryScriptBlobKind : byte
{
    PowerShellScriptBlock = 1,
    PowerShellCoreScriptBlock = 2,
    AmsiBuffer = 3,
}

/// <summary>
/// Bounded comment-stripped UTF-8 script or AMSI content blob (SVE2 Tag 11, &lt;= 32 KiB per blob).
/// </summary>
public sealed record TelemetryScriptBlobEvent(
    long Sequence,
    DateTimeOffset TimestampUtc,
    TelemetryScriptBlobKind Kind,
    int ProcessId,
    ulong ProcessStartKey,
    string? ProcessName,
    string? ScriptId,
    string? ContentHashHex,
    string? PathOrAppName,
    string Content,
    bool IsTruncated = false);

public sealed record TelemetryProcessCpuDelta(
    int ProcessId,
    ulong ProcessStartKey,
    double CpuPercent,
    long KernelTicksDelta,
    long UserTicksDelta,
    int SampleWindowMs);

/// <summary>
/// Per-category telemetry loss since the last acknowledged batch.
/// </summary>
/// <remarks>
/// The <c>*Dropped</c> counters are records the guest wanted to deliver and lost, so detection has a real
/// coverage gap. <see cref="ApiShed"/> counts API records the guest declined on purpose under load because
/// no detection rule consumes them; it is reported for diagnostics and is not a coverage gap.
/// </remarks>
public sealed record TelemetryCategoryDropDelta(
    long FileReadDropped = 0,
    long FileMutationDropped = 0,
    long RegistryDropped = 0,
    long NetworkDropped = 0,
    long ApiDropped = 0,
    long SignalDropped = 0,
    long ApiShed = 0);

/// <summary>
/// Bits of <see cref="TelemetryApiEvent.Flags"/> that say something about the program. The API hook sets
/// further bits that only describe the record: structured, truncated, or rate-limited arguments, a pointer
/// it could not read, and a TLS session key that it captured. Those are normal for ordinary programs, so
/// never test the whole field against zero.
/// </summary>
public static class TelemetryApiEventFlags
{
    public const uint RemoteSessionProbe = 0x0001;
    public const uint DeviceProbe = 0x0002;
    public const uint HookTampering = 0x0004;
    public const uint ChildCreatedSuspended = 0x0008;
    public const uint ChildInjectTimedOut = 0x0010;
    public const uint MemoryPayloadExtracted = 0x0100;
    public const uint HardwareBreakpointContext = 0x0800;

    /// <summary>Every bit that marks a call as suspicious.</summary>
    public const uint Suspicious = RemoteSessionProbe
        | DeviceProbe
        | HookTampering
        | ChildCreatedSuspended
        | ChildInjectTimedOut
        | MemoryPayloadExtracted
        | HardwareBreakpointContext;
}

public sealed record TelemetryApiEvent(
    long Sequence,
    DateTimeOffset TimestampUtc,
    uint ApiId,
    string Category,
    string ApiName,
    string? ModuleName,
    string? ArgumentsSummary,
    string? ReturnStatus,
    string? ProcessName,
    int ProcessId,
    int ThreadId = 0,
    ulong ProcessStartKey = 0,
    uint CallerTrustTier = 1,
    string? CallerModule = null,
    uint Flags = 0,
    string? Detail = null,
    TelemetrySource Source = TelemetrySource.UserApiHook,
    int TargetProcessId = 0,
    ushort AuxPort = 0);

public sealed record TelemetrySecuritySignal(
    long Sequence,
    DateTimeOffset TimestampUtc,
    string SignalCode,
    string Category,
    TelemetrySignalSeverity Severity,
    TelemetryTrustLevel TrustLevel,
    int Score,
    string Summary,
    string? Detail = null,
    string? ProcessName = null,
    int ProcessId = 0,
    ulong ProcessStartKey = 0,
    TelemetrySource Source = TelemetrySource.HostAudit);

public sealed record TelemetryHealthMetric(
    DateTimeOffset TimestampUtc,
    string SessionName,
    long EventsLost,
    long RealTimeBuffersLost,
    long RingDropped,
    long HookRingDropped = 0,
    bool BulkSheddingActive = false,
    string? Detail = null);

public sealed record SandboxTelemetrySnapshot(
    string SandboxId,
    string SandboxName,
    bool IsRunning,
    bool CanOfflineScan,
    bool HasOfflineScan,
    DateTimeOffset? LastOfflineScanUtc,
    IReadOnlyList<TelemetryProcessRecord> Processes,
    IReadOnlyList<TelemetryFileEvent> Files,
    IReadOnlyList<TelemetryRegistryEvent> Registry,
    IReadOnlyList<TelemetryNetworkEvent> Network,
    long LastSequence,
    IReadOnlyList<TelemetryArtifactRecord>? OfflineArtifacts = null,
    IReadOnlyDictionary<string, string>? ProcessIconsBase64 = null,
    long DatabaseSizeBytes = 0,
    bool IsMonitoringEnabled = true,
    GuestAgentHealth AgentHealth = GuestAgentHealth.Healthy,
    IReadOnlyList<TelemetryApiEvent>? ApiEvents = null,
    IReadOnlyList<TelemetrySecuritySignal>? SecuritySignals = null,
    IReadOnlyList<TelemetryHealthMetric>? HealthMetrics = null,
    bool IsArchived = false,
    bool HasDisk = true,
    DateTimeOffset? ArchivedAtUtc = null);

public sealed record TelemetrySummaryResponse(
    string SandboxId,
    string SandboxName,
    bool IsRunning,
    bool IsMonitoringEnabled,
    bool CanOfflineScan,
    bool HasOfflineScan,
    DateTimeOffset? LastOfflineScanUtc,
    long LastSequence,
    long DatabaseSizeBytes,
    int ProcessCount,
    int ArtifactCount,
    int FileCount,
    int RegistryCount,
    int NetworkCount,
    bool HasExtractableArtifacts,
    IReadOnlyList<TelemetryProcessRecord> GraphProcesses,
    IReadOnlyList<TelemetryFileEvent> GraphFiles,
    IReadOnlyList<TelemetryRegistryEvent> GraphRegistry,
    IReadOnlyList<TelemetryNetworkEvent> GraphNetwork,
    IReadOnlyDictionary<int, string>? GraphProcessImagePathsByPid = null,
    IReadOnlyDictionary<string, string>? ProcessIconsBase64 = null,
    GuestAgentHealth AgentHealth = GuestAgentHealth.Healthy,
    int ApiCount = 0,
    int SecuritySignalCount = 0,
    IReadOnlyList<TelemetrySecuritySignal>? SecuritySignals = null,
    IReadOnlyList<TelemetryHealthMetric>? LatestHealthMetrics = null,
    string? Etag = null,
    bool NotModified = false,
    bool IsForensicHoldActive = false,
    string? ForensicHoldReason = null,
    long ProcessRevision = 0,
    long AnalysisRevision = 0,
    long ReportRevision = 0,
    int? SafetyScore = null,
    string? Verdict = null,
    int DetectionAlertCount = 0,
    bool HasCoverageGap = false,
    string? CoverageGapReason = null,
    bool IsArchived = false,
    LifecycleMode LifecycleMode = LifecycleMode.Persistent,
    bool HasDisk = true,
    DateTimeOffset? ArchivedAtUtc = null,
    long TotalStorageBytes = 0);

public sealed record TelemetrySandboxOverviewItem(
    string SandboxId,
    bool IsMonitoringEnabled,
    int ProcessCount,
    int ArtifactCount,
    int ExtractableArtifactCount,
    int PersistenceCount,
    int BlockedNetworkCount,
    DateTimeOffset? LastEventUtc = null,
    string? PrimaryProcessIconBase64 = null,
    int? SafetyScore = null,
    string? Verdict = null,
    int DetectionAlertCount = 0,
    bool IsForensicHoldActive = false,
    string? SandboxName = null,
    bool IsArchived = false,
    LifecycleMode LifecycleMode = LifecycleMode.Persistent,
    bool HasDisk = true,
    long StorageSizeBytes = 0,
    string? TemplateName = null,
    string? LaunchTargetPath = null,
    bool LaunchTargetIsDirectory = false,
    DateTimeOffset? ArchivedAtUtc = null,
    DateTimeOffset? StartedAtUtc = null);

public sealed record TelemetryOverviewResponse(
    IReadOnlyList<TelemetrySandboxOverviewItem> Items,
    string? Etag = null,
    bool NotModified = false);

public sealed record TelemetryPageQueryRequest(
    string SandboxId,
    TelemetryPageTab Tab,
    int Page = 1,
    int PageSize = 50,
    string? SearchText = null,
    string? FilterKey = null,
    string? SortColumn = null,
    bool SortDescending = false,
    string? LocateItemKey = null,
    bool IncludeIcons = true,
    TelemetryFilterGroup? FilterGroup = null,
    long? CursorSequence = null,
    string? CursorDirection = null,
    int ProcessId = 0,
    ulong ProcessStartKey = 0);

public sealed record TelemetryPageResponse(
    string SandboxId,
    TelemetryPageTab Tab,
    int Page,
    int PageSize,
    int TotalCount,
    int TotalPages,
    long LastSequence,
    int? LocatedRowIndexOnPage = null,
    IReadOnlyList<TelemetryProcessRecord>? Processes = null,
    IReadOnlyList<int>? ProcessDepths = null,
    IReadOnlyList<TelemetryArtifactRecord>? Artifacts = null,
    IReadOnlyList<TelemetryFileEvent>? Files = null,
    IReadOnlyList<TelemetryRegistryEvent>? Registry = null,
    IReadOnlyList<TelemetryNetworkEvent>? Network = null,
    IReadOnlyDictionary<int, string>? ProcessImagePathsByPid = null,
    IReadOnlyDictionary<string, string>? ProcessIconsBase64 = null,
    IReadOnlyList<TelemetryApiEvent>? ApiEvents = null,
    IReadOnlyList<TelemetrySecuritySignal>? SecuritySignals = null);

public sealed record GuestTelemetryBatch(
    long LastSequence,
    IReadOnlyList<TelemetryProcessRecord> Processes,
    IReadOnlyList<TelemetryFileEvent> Files,
    IReadOnlyList<TelemetryRegistryEvent> Registry,
    IReadOnlyList<TelemetryNetworkEvent> Network,
    IReadOnlyDictionary<string, string>? ProcessIconsBase64 = null,
    string? AgentInstanceId = null,
    long? ProcessRevision = null,
    IReadOnlyList<TelemetryApiEvent>? ApiEvents = null,
    IReadOnlyList<TelemetrySecuritySignal>? SecuritySignals = null,
    IReadOnlyList<TelemetryHealthMetric>? HealthMetrics = null,
    TelemetryCategoryDropDelta? CategoryDropDelta = null,
    IReadOnlyList<TelemetryProcessCpuDelta>? ProcessCpuDeltas = null,
    [property: JsonIgnore] IReadOnlyList<GuestProcessImageSignatureEvent>? ProcessImageSignatures = null,
    [property: JsonIgnore] IReadOnlyList<TelemetryStructuredEtwEvent>? StructuredEtwEvents = null,
    [property: JsonIgnore] IReadOnlyList<TelemetryScriptBlobEvent>? ScriptBlobs = null);

public sealed record GetProcessIconsRequest(
    string SandboxId,
    IReadOnlyList<string> ImagePaths);

public sealed record GetProcessIconsResponse(
    string SandboxId,
    IReadOnlyDictionary<string, string> ProcessIconsBase64);

public sealed record SandboxTimelineRequest(
    string SandboxId,
    int Page = 1,
    int PageSize = 500,
    long? CursorSequence = null,
    string? CursorDirection = null,
    DateTimeOffset? WindowStartUtc = null,
    DateTimeOffset? WindowEndUtc = null,
    int? ProcessId = null,
    ulong? ProcessStartKey = null,
    IReadOnlyList<string>? Categories = null,
    TelemetrySignalSeverity? MinSeverity = null,
    string? SearchText = null,
    int BucketCount = 128,
    bool IncludeProcessSpans = true,
    bool IncludeDensityBuckets = true,
    DateTimeOffset? SeekTimestampUtc = null);

public sealed record TimelineProcessSpanDto(
    string InstanceKey,
    int ProcessId,
    int ParentProcessId,
    ulong ProcessStartKey,
    string ImageName,
    string? ImagePath,
    DateTimeOffset StartedAtUtc,
    DateTimeOffset? ExitedAtUtc,
    bool IsAlive,
    bool IsTrackedRoot,
    int Depth,
    TelemetrySignalSeverity MaxSeverity = TelemetrySignalSeverity.Info,
    int SignalCount = 0,
    int EventCount = 0);

public sealed record TimelineDensityBucketDto(
    int BucketIndex,
    DateTimeOffset StartUtc,
    DateTimeOffset EndUtc,
    int TotalCount,
    int FileCount,
    int RegistryCount,
    int NetworkCount,
    int ApiCount,
    int SignalCount,
    TelemetrySignalSeverity MaxSeverity = TelemetrySignalSeverity.Info);

public sealed record TimelineEventDto(
    long Sequence,
    DateTimeOffset TimestampUtc,
    string Category,
    string Action,
    string Target,
    string? Detail,
    int ProcessId,
    ulong ProcessStartKey,
    string? ProcessName,
    TelemetrySignalSeverity Severity = TelemetrySignalSeverity.Info,
    TelemetryTrustLevel TrustLevel = TelemetryTrustLevel.GuestReported,
    TelemetrySource Source = TelemetrySource.LiveKernel,
    bool IsHighlighted = false);

public sealed record SandboxTimelineResponse(
    string SandboxId,
    int Page,
    int PageSize,
    int TotalCount,
    int TotalPages,
    long LastSequence,
    DateTimeOffset? SessionStartUtc,
    DateTimeOffset? SessionEndUtc,
    IReadOnlyList<TimelineProcessSpanDto> ProcessSpans,
    IReadOnlyList<TimelineDensityBucketDto> DensityBuckets,
    IReadOnlyList<TimelineEventDto> Events);

public enum UnifiedBehaviorDomain
{
    Files = 0,
    Registry = 1,
    Network = 2,
    Api = 3,
}

[Flags]
public enum UnifiedSourceMask
{
    None = 0,
    Etw = 1,
    Api = 2,
    EtwAndApi = Etw | Api,
}

public sealed record UnifiedBehaviorEventDto(
    long UnifiedSeq,
    UnifiedBehaviorDomain Domain,
    string? Subcategory,
    string AnchorTable,
    long AnchorSeq,
    DateTimeOffset TimestampUtc,
    UnifiedSourceMask Sources,
    string Action,
    string Target,
    string? DetailSummary,
    bool IsFlagged,
    int ProcessId,
    ulong ProcessStartKey,
    string? ProcessName,
    string? PrimaryApiName,
    string? ReturnStatus,
    uint CallerTrustTier,
    int LinkedRecordCount,
    long SizeOrBytes = 0,
    bool CanExtract = false,
    string? Sha256 = null,
    string? OldPath = null,
    string? ValueName = null,
    string? ValueData = null,
    bool IsPersistence = false,
    string? Protocol = null,
    int RemotePort = 0,
    string? DomainName = null,
    bool IsBlocked = false,
    string? ModuleName = null,
    string? CallerModule = null,
    int ThreadId = 0);

public sealed record UnifiedBehaviorEvidenceRef(
    string SourceTable,
    long SourceSeq,
    string SourceKind,
    DateTimeOffset TimestampUtc,
    string Summary,
    string? Detail = null);

public sealed record UnifiedBehaviorPageRequest(
    string SandboxId,
    UnifiedBehaviorDomain Domain,
    int Page = 1,
    int PageSize = 50,
    string? SearchText = null,
    string? SourceFilter = null,
    string? SubcategoryFilter = null,
    int? ProcessId = null,
    ulong? ProcessStartKey = null,
    bool FlaggedOnly = false,
    string? SortColumn = null,
    bool SortDescending = true,
    string? LocateItemKey = null,
    long? CursorSequence = null,
    string? CursorDirection = null,
    TelemetryFilterGroup? FilterGroup = null);

public sealed record UnifiedBehaviorPageResponse(
    string SandboxId,
    UnifiedBehaviorDomain Domain,
    int Page,
    int PageSize,
    int TotalCount,
    int TotalPages,
    long LastSequence,
    IReadOnlyList<UnifiedBehaviorEventDto> Items,
    int? LocatedRowIndexOnPage = null,
    bool IsLegacyReadOnlyFallback = false,
    IReadOnlyDictionary<int, string>? ProcessImagePathsByPid = null);

public sealed record UnifiedBehaviorEvidenceRequest(
    string SandboxId,
    long UnifiedSeq,
    string? FallbackTable = null,
    long FallbackSeq = 0);

public sealed record UnifiedBehaviorEvidenceResponse(
    string SandboxId,
    long UnifiedSeq,
    IReadOnlyList<UnifiedBehaviorEvidenceRef> Records);

/// <summary>Facts about exported artifact archives that the user interfaces have to tell the user.</summary>
public static class ArtifactArchiveFormat
{
    /// <summary>
    /// Password of every exported artifact ZIP, by convention of the malware analysis community. It keeps
    /// security software and accidental double-clicks away from live samples; it is not a secret.
    /// </summary>
    public const string Password = "infected";
}

public sealed record ExtractArtifactsRequest(
    string SandboxId,
    IReadOnlyList<string>? GuestPaths = null,
    string? OutputZipPath = null);

public sealed record DumpProcessMemoryRequest(
    string SandboxId,
    int ProcessId,
    string? OutputFilePath = null);

public sealed record DeleteTelemetryRequest(
    IReadOnlyList<string> SandboxIds);

public sealed record DeleteTelemetryResult(
    IReadOnlyList<string> DeletedSandboxIds,
    IReadOnlyList<string> ClearedSandboxIds,
    IReadOnlyList<string> SkippedSandboxIds,
    long FreedBytes);

public sealed record RenameTelemetryRequest(
    string SandboxId,
    string Name);

public sealed record ExportBehaviorReportRequest(
    IReadOnlyList<string> SandboxIds,
    string? OutputPath = null,
    string? Format = null);

public sealed record BehaviorReportDocument(
    string SchemaVersion,
    DateTimeOffset ExportedAtUtc,
    string SandboxId,
    string SandboxName,
    LifecycleMode LifecycleMode,
    bool IsRunning,
    bool IsArchived,
    bool HasDisk,
    string? TemplateName,
    DateTimeOffset? StartedAtUtc,
    DateTimeOffset? ArchivedAtUtc,
    bool HasOfflineScan,
    DateTimeOffset? LastOfflineScanUtc,
    long StorageSizeBytes,
    int ProcessCount,
    int ArtifactCount,
    int ExtractableArtifactCount,
    int FileCount,
    int RegistryCount,
    int NetworkCount,
    int ApiCount,
    int SecuritySignalCount,
    IReadOnlyList<TelemetrySecuritySignal> SecuritySignals,
    IReadOnlyList<TelemetryProcessRecord> Processes,
    IReadOnlyList<TelemetryArtifactRecord> Artifacts,
    IReadOnlyList<TelemetryFileEvent> Files,
    IReadOnlyList<TelemetryRegistryEvent> Registry,
    IReadOnlyList<TelemetryNetworkEvent> Network,
    IReadOnlyList<TelemetryApiEvent> ApiEvents);

[JsonSourceGenerationOptions(
    PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase,
    WriteIndented = true,
    DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
    UseStringEnumConverter = true)]
[JsonSerializable(typeof(BehaviorReportDocument))]
[JsonSerializable(typeof(TelemetryStaticCapabilityDto))]
[JsonSerializable(typeof(IReadOnlyList<TelemetryStaticCapabilityDto>))]
[JsonSerializable(typeof(TelemetryStaticProfileDto))]
public sealed partial class BehaviorReportJsonContext : JsonSerializerContext;
