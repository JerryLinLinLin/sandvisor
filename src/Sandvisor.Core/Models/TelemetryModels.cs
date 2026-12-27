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
    HookSignal = 6,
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
    int BootSeq = 1);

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
    bool IsFromDiskScan);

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
    ulong ProcessStartKey = 0)
{
    public const string ReadRequestAction = "ReadRequested";
}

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
    ulong ProcessStartKey = 0);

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
    ulong ProcessStartKey = 0)
{
    // Present together only for an observed guest socket tuple. Older agents and host-only
    // observations retain their original remote-endpoint representation.
    public string? LocalAddress { get; init; }
    public ushort? LocalPort { get; init; }
    public string? Operation { get; init; }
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
    TelemetrySource Source = TelemetrySource.UserApiHook);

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
    IReadOnlyList<TelemetryHealthMetric>? HealthMetrics = null);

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
    BehaviorRuleSummary? BehaviorRules = null)
{
    /// <summary>Only for an explicit authorized query. BootId is an opaque correlation token.</summary>
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public Analysis.ProcessNetworkTelemetry? SocketEvidence { get; init; }
}

/// <summary>Use the run and epoch advertised by the current Inspector socket status.</summary>
public sealed record SocketEvidenceQuery(Guid Run, Guid Epoch);

public sealed record TelemetrySandboxOverviewItem(
    string SandboxId,
    bool IsMonitoringEnabled,
    int ProcessCount,
    int ArtifactCount,
    int ExtractableArtifactCount,
    int PersistenceCount,
    int BlockedNetworkCount,
    DateTimeOffset? LastEventUtc = null,
    string? PrimaryProcessIconBase64 = null);

public sealed record TelemetryOverviewResponse(
    IReadOnlyList<TelemetrySandboxOverviewItem> Items);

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
    TelemetryFilterGroup? FilterGroup = null);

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
    IReadOnlyList<TelemetryApiEvent>? ApiEvents = null)
{
    /// <summary>Single minimized guest report selected by its host evidence sequence.</summary>
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public TelemetrySecuritySignal? HookSignal { get; init; }
}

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
    IReadOnlyList<TelemetryHealthMetric>? HealthMetrics = null)
{
    // Order a partial snapshot for attribution without acknowledging the unseen process suffix.
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public long? ProcessPrefixRevision { get; init; }
}

public sealed record ExtractArtifactsRequest(
    string SandboxId,
    IReadOnlyList<string>? GuestPaths = null,
    string? OutputZipPath = null);

public sealed record DumpProcessMemoryRequest(
    string SandboxId,
    int ProcessId,
    string? OutputFilePath = null);
