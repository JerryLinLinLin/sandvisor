using System.Text.Json.Serialization;

namespace Sandvisor.Core.Models;

public static class SandvisorConstants
{
    public const string ServiceName = "SandvisorService";
    public const string ServiceDisplayName = "Sandvisor Virtualization Control Service";
    public const string GuestAgentServiceName = "SandvisorGuestAgent";
    public const string PipeName = "Sandvisor.Control.v1";
    public const string MutexAppSingleInstance = "Local\\Sandvisor.App.SingleInstance";
    public const string AppActivationPipePrefix = "Sandvisor.App.Activate.v1.";
    public const string GuestRailTrackerPipeName = "Sandvisor.Guest.RailTracker.v1";
    public const string GuestAgentInstalledPath = @"C:\Program Files\Sandvisor\Sandvisor.GuestAgent.exe";
    public const string DefaultGuestSharesRoot = @"C:\SandvisorShares";

    // Dedicated HvSocket Service GUIDs following Microsoft's AF_HYPERV port-template convention
    public static readonly Guid ControlChannelServiceId = new("53414E44-0001-4B56-8000-53414E445649");
    public static readonly Guid RdpTunnelServiceId = new("53414E44-0002-4B56-8000-53414E445649");

    // Standard Windows HCS Plan 9 HvSocket port (maps to 0000C351-FACB-11E6-BD58-64006A7986D3)
    public const uint Plan9Port = 50001;
    public static readonly Guid Plan9ServiceId = new("0000C351-FACB-11E6-BD58-64006A7986D3");

    public const string DefaultDataRoot = @"C:\ProgramData\Sandvisor";
    public const string DefaultGuestUsername = "admin";
    public const string WinFspDownloadUrl = "https://github.com/winfsp/winfsp/releases/download/v2.2/winfsp-2.2.26323.msi";
    public const string WinFspInstallerFileName = "winfsp-2.2.26323.msi";

    public static Guid PortToHvSocketServiceId(uint port) =>
        new((int)port, unchecked((short)0xFACB), 0x11E6, 0xBD, 0x58, 0x64, 0x00, 0x6A, 0x79, 0x86, 0xD3);
}

public static class IpcCommandNames
{
    public const string GetStatus = "GetStatus";
    public const string UpdateSettings = "UpdateSettings";
    public const string InspectIso = "InspectIso";
    public const string BuildBaseImage = "BuildBaseImage";
    public const string GetBuildProgress = "GetBuildProgress";
    public const string DeleteBaseImage = "DeleteBaseImage";
    public const string CreateTemplate = "CreateTemplate";
    public const string CloneTemplate = "CloneTemplate";
    public const string StartTemplateMaintenance = "StartTemplateMaintenance";
    public const string SealTemplate = "SealTemplate";
    public const string DeleteTemplate = "DeleteTemplate";
    public const string UpsertSandbox = "UpsertSandbox";
    public const string DeleteSandbox = "DeleteSandbox";
    public const string LaunchSandbox = "LaunchSandbox";
    public const string StopSandbox = "StopSandbox";
    public const string RestartSandbox = "RestartSandbox";
    public const string SaveSandboxState = "SaveSandboxState";
    public const string CreateSnapshot = "CreateSnapshot";
    public const string RollbackSnapshot = "RollbackSnapshot";
    public const string DeleteSnapshot = "DeleteSnapshot";
    public const string CompactSandboxDisk = "CompactSandboxDisk";
    public const string UpdateNetworkAcl = "UpdateNetworkAcl";
    public const string EnumerateHostAdapters = "EnumerateHostAdapters";
    public const string GetActivityLog = "GetActivityLog";
    public const string ClearActivityLog = "ClearActivityLog";
    public const string ExportDiagnostics = "ExportDiagnostics";
    public const string GetSandboxTelemetry = "GetSandboxTelemetry";
    public const string GetSandboxTelemetrySummary = "GetSandboxTelemetrySummary";
    public const string QuerySandboxTelemetryPage = "QuerySandboxTelemetryPage";
    public const string RunOfflineDiskScan = "RunOfflineDiskScan";
    public const string ExtractArtifacts = "ExtractArtifacts";
    public const string DumpProcessMemory = "DumpProcessMemory";
}

public static class GuestControlCommands
{
    public const string Ping = "Ping";
    public const string MountPlan9Share = "MountPlan9Share";
    public const string UnmountPlan9Share = "UnmountPlan9Share";
    public const string ReceiveFile = "ReceiveFile";
    public const string ReadFile = "ReadFile";
    public const string LaunchProcess = "LaunchProcess";
    public const string GetActiveProcesses = "GetActiveProcesses";
    public const string GetTelemetry = "GetTelemetry";
    public const string ConfigureTelemetry = "ConfigureTelemetry";
    public const string DumpProcessMemory = "DumpProcessMemory";
    public const string FlushVolumes = "FlushVolumes";
    public const string UpgradeAgent = "UpgradeAgent";
    public const string GetDiagnostics = "GetDiagnostics";
    public const string ShutdownGuest = "ShutdownGuest";
}

// ---------- Host <-> Service Named Pipe IPC Protocol ----------

public sealed record IpcRequest(
    string RequestId,
    string Command,
    LaunchSandboxRequest? Launch = null,
    string? SandboxId = null,
    string? TemplateId = null,
    string? BaseImageId = null,
    string? SnapshotId = null,
    string? Name = null,
    string? Path = null,
    string? Arguments = null,
    SandboxProfile? Profile = null,
    SandvisorGlobalSettings? Settings = null,
    BuildBaseImageRequest? BuildBaseImage = null,
    CreateTemplateRequest? CreateTemplate = null,
    UpdateNetworkAclRequest? UpdateNetworkAcl = null,
    long? AfterActivityId = null,
    string? ClientLanguage = null,
    long? AfterSequence = null,
    ExtractArtifactsRequest? ExtractArtifacts = null,
    DumpProcessMemoryRequest? DumpProcessMemory = null,
    TelemetryPageQueryRequest? TelemetryPageQuery = null);

public sealed record LaunchSandboxRequest(
    string? TargetPath,
    string? Arguments,
    LifecycleMode LifecycleMode,
    string? SandboxId = null,
    string? TemplateId = null,
    NetworkIsolationMode? NetworkOverride = null,
    bool ForceHostInstalledRun = false,
    NetworkProfileConfig? CustomNetworkProfile = null,
    IReadOnlyList<string>? AdditionalTargetPaths = null);

public sealed record BuildBaseImageRequest(
    string IsoPath,
    int ImageIndex,
    string Name,
    string? GuestAgentBinaryPath = null,
    string? WinFspMsiPath = null,
    bool CreateDefaultTemplate = false);

public sealed record CreateTemplateRequest(
    string Name,
    string Description,
    string BaseImageId);

public sealed record UpdateNetworkAclRequest(
    string SandboxId,
    NetworkProfileConfig Network);

public sealed record IpcResponse(
    string RequestId,
    bool Success,
    string? ErrorMessage = null,
    SandvisorStateDocument? State = null,
    IReadOnlyList<RunningSandboxInfo>? RunningSandboxes = null,
    RunningSandboxInfo? LaunchedSandbox = null,
    WarmStandbyStatus? StandbyStatus = null,
    IReadOnlyList<HostGpuDeviceInfo>? HostGpus = null,
    IReadOnlyList<IsoEditionInfo>? IsoEditions = null,
    BaseImageRecord? BaseImage = null,
    SoftwareTemplateRecord? Template = null,
    SandboxProfile? Sandbox = null,
    SnapshotRecord? Snapshot = null,
    BuildProgressInfo? BuildProgress = null,
    long? CompactedSavedBytes = null,
    bool RequiresRestart = false,
    string? WarningMessage = null,
    IReadOnlyList<string>? LiveAppliedChanges = null,
    IReadOnlyList<string>? HostNetworkAdapters = null,
    IReadOnlyList<ActivityLogEntry>? ActivityEntries = null,
    string? DiagnosticBundlePath = null,
    SandboxTelemetrySnapshot? Telemetry = null,
    string? ExtractedArtifactPath = null,
    string? MemoryDumpPath = null,
    string? ActiveLaunchPhase = null,
    TelemetrySummaryResponse? TelemetrySummary = null,
    TelemetryPageResponse? TelemetryPage = null);

public sealed record BuildProgressInfo(
    string OperationId,
    string Stage,
    int PercentComplete,
    bool IsCompleted,
    string? ErrorMessage = null,
    string? StageKey = null,
    IReadOnlyList<string>? StageArgs = null,
    IReadOnlyList<BuildStepProgress>? CompletedSteps = null);

public sealed record AppActivationMessage(IReadOnlyList<string> Arguments);

// ---------- Host Service <-> GuestAgent HvSocket Control Protocol ----------

public sealed record GuestControlRequest(
    string RequestId,
    string Command,
    string? ShareAccessName = null,
    string? MountPoint = null,
    bool ReadOnly = true,
    uint Plan9Port = SandvisorConstants.Plan9Port,
    string? ExecutablePath = null,
    string? FilePath = null,
    string? WorkingDirectory = null,
    string? Arguments = null,
    string? DestinationPath = null,
    string? ContentBase64 = null,
    bool IsFinalChunk = true,
    long FileOffset = 0,
    int GracePeriodSeconds = 30,
    int? ProcessId = null,
    long? AfterSequence = null,
    int? MaxChunkBytes = null,
    string? ExpectedSha256 = null,
    string? ServiceName = null,
    bool GrantUserAccess = true,
    bool DeleteAfterRead = false,
    bool? TelemetryEnabled = null,
    bool? TrackInteractiveShellChildren = null,
    IReadOnlyList<string>? WatchLaunchPaths = null,
    bool? DebugLoggingEnabled = null);

public sealed record GuestControlResponse(
    string RequestId,
    bool Success,
    string? ErrorMessage = null,
    int? LaunchedProcessId = null,
    int? ActiveProcessCount = null,
    bool? ProcessTreeExited = null,
    string? GuestAgentVersion = null,
    string? ResolvedGuestPath = null,
    GuestTelemetryBatch? Telemetry = null,
    string? ContentBase64 = null,
    long? TotalFileBytes = null,
    bool? IsEndOfFile = null,
    string? AgentSha256 = null,
    string? DiagnosticsLog = null);

[JsonSourceGenerationOptions(
    PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase,
    DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
    UseStringEnumConverter = true)]
[JsonSerializable(typeof(IpcRequest))]
[JsonSerializable(typeof(IpcResponse))]
[JsonSerializable(typeof(LaunchSandboxRequest))]
[JsonSerializable(typeof(BuildBaseImageRequest))]
[JsonSerializable(typeof(CreateTemplateRequest))]
[JsonSerializable(typeof(UpdateNetworkAclRequest))]
[JsonSerializable(typeof(ExtractArtifactsRequest))]
[JsonSerializable(typeof(DumpProcessMemoryRequest))]
[JsonSerializable(typeof(BuildProgressInfo))]
[JsonSerializable(typeof(BuildStepProgress))]
[JsonSerializable(typeof(IReadOnlyList<BuildStepProgress>))]
[JsonSerializable(typeof(ActivityLogEntry))]
[JsonSerializable(typeof(IReadOnlyList<ActivityLogEntry>))]
[JsonSerializable(typeof(TelemetryProcessRecord))]
[JsonSerializable(typeof(TelemetryArtifactRecord))]
[JsonSerializable(typeof(TelemetryFileEvent))]
[JsonSerializable(typeof(TelemetryRegistryEvent))]
[JsonSerializable(typeof(TelemetryNetworkEvent))]
[JsonSerializable(typeof(SandboxTelemetrySnapshot))]
[JsonSerializable(typeof(TelemetrySummaryResponse))]
[JsonSerializable(typeof(TelemetryPageQueryRequest))]
[JsonSerializable(typeof(TelemetryFilterGroup))]
[JsonSerializable(typeof(TelemetryFilterCondition))]
[JsonSerializable(typeof(IReadOnlyList<TelemetryFilterCondition>))]
[JsonSerializable(typeof(TelemetryPageResponse))]
[JsonSerializable(typeof(GuestTelemetryBatch))]
[JsonSerializable(typeof(AppActivationMessage))]
[JsonSerializable(typeof(GuestControlRequest))]
[JsonSerializable(typeof(GuestControlResponse))]
public sealed partial class SandvisorIpcJsonContext : JsonSerializerContext;
