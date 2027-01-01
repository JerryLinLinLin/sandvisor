using System.Text.Json.Serialization;
using Sandvisor.Core.Detection;
using Sandvisor.Core.Diagnostics;

namespace Sandvisor.Core.Models;

public static class SandvisorConstants
{
    public const string ServiceName = "SandvisorService";
    public const string ServiceDisplayName = "Sandvisor Virtualization Control Service";
    public const string GuestAgentServiceName = "SysDispBroker";
    public const string PipeName = "Sandvisor.Control.v1";
    public const string MutexAppSingleInstance = "Local\\Sandvisor.App.SingleInstance";
    public const string AppActivationPipePrefix = "Sandvisor.App.Activate.v1.";
    public const string GuestRailTrackerPipeName = "msipc.sess.default";
    public const string GuestAgentInstalledPath = @"C:\ProgramData\Microsoft\Windows\SysCache\sysdisp.exe";
    public const string DefaultGuestSharesRoot = @"C:\Shared";

    // Dedicated HvSocket Service GUIDs following Microsoft's AF_HYPERV port-template convention
    public static readonly Guid ControlChannelServiceId = new("53414E44-0001-4B56-8000-53414E445649");
    public static readonly Guid RdpTunnelServiceId = new("53414E44-0002-4B56-8000-53414E445649");
    public static readonly Guid VpnTunnelServiceId = new("53414E44-0003-4B56-8000-53414E445649");

    // Standard Windows HCS Plan 9 HvSocket port (maps to 0000C351-FACB-11E6-BD58-64006A7986D3)
    public const uint Plan9Port = 50001;
    public static readonly Guid Plan9ServiceId = new("0000C351-FACB-11E6-BD58-64006A7986D3");

    // Authenticated host-hosted virtual read-only 9P HvSocket port (maps to 0000C352-FACB-11E6-BD58-64006A7986D3)
    public const uint VirtualPlan9Port = 50002;
    public static readonly Guid VirtualPlan9ServiceId = new("0000C352-FACB-11E6-BD58-64006A7986D3");

    public const string DefaultDataRoot = @"C:\ProgramData\Sandvisor";
    public const string DefaultUpdatesStagingRoot = @"C:\ProgramData\SandvisorUpdates";
    public const string ServiceVersionFileName = "service-version.txt";
    public const string InstallOwnerSidFileName = "install-owner.sid";
    public const string DefaultGuestUsername = "admin";
    public const string WinFspDownloadUrl = "https://github.com/winfsp/winfsp/releases/download/v2.2/winfsp-2.2.26323.msi";
    public const string WinFspInstallerFileName = "winfsp-2.2.26323.msi";
    public const string WinFspExpectedSha256 = "36ce01f9eedbbe6842b7fb4bedc79d7d4f71983e8aceb6877b46a07b331c7e19";

    public const string WintunDllFileName = "wintun.dll";
    public const string WintunExpectedSha256 = "e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce";
    public const string HevSocks5TunnelFileName = "hev-socks5-tunnel.exe";
    public const string HevSocks5TunnelExpectedSha256 = "e4f3bdbde1bb7449c31b0c84894bc2c494482b3284a99c021479dbfcf5806578";
    public const string HevSocks5TunnelExpectedPeAuthenticodeSha256 = "c6fecca2398cdb5fdeaf2151af42d17b30a9acc6fdf70f2ef924247ecd54de90";
    public const string HevSocks5TunnelDownloadUrl = "https://github.com/heiher/hev-socks5-tunnel/releases/download/2.21.0/hev-socks5-tunnel-win-x64.zip";
    public const string HevSocks5TunnelZipExpectedSha256 = "cd29efd53b03948e234bf94cd111e11e3504156e6b1f8c5d575c15dfbbc5bf5e";

    public const string HookX64DllFileName = "Sandvisor.Hook.x64.dll";
    public const string HookX86DllFileName = "Sandvisor.Hook.x86.dll";

    public const string GuestVpnAdapterName = "Ethernet2";
    public const string GuestVpnIpv4Address = "10.253.0.2";
    public const string GuestVpnGatewayIpv4 = "10.253.0.1";
    public const string GuestVpnIpv6Address = "fd53:5650:4e00::2";
    public const string GuestVpnGatewayIpv6 = "fd53:5650:4e00::1";
    public const int GuestVpnMtu = 1400;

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
    public const string RenameBaseImage = "RenameBaseImage";
    public const string CreateTemplate = "CreateTemplate";
    public const string GetTemplateBuildProgress = "GetTemplateBuildProgress";
    public const string CancelTemplateBuild = "CancelTemplateBuild";
    public const string CloneTemplate = "CloneTemplate";
    public const string RenameTemplate = "RenameTemplate";
    public const string StartTemplateMaintenance = "StartTemplateMaintenance";
    public const string SealTemplate = "SealTemplate";
    public const string DeleteTemplate = "DeleteTemplate";
    public const string UpsertSandbox = "UpsertSandbox";
    public const string RenameSandbox = "RenameSandbox";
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
    public const string EnumerateHostVpnAdapters = "EnumerateHostVpnAdapters";
    public const string GetActivityLog = "GetActivityLog";
    public const string ClearActivityLog = "ClearActivityLog";
    public const string RecordClientActivity = "RecordClientActivity";
    public const string ExportDiagnostics = "ExportDiagnostics";
    public const string GetSandboxTelemetry = "GetSandboxTelemetry";
    public const string GetSandboxTelemetrySummary = "GetSandboxTelemetrySummary";
    public const string GetSandboxRuntimeMetrics = "GetSandboxRuntimeMetrics";
    public const string GetTelemetryOverview = "GetTelemetryOverview";
    public const string QuerySandboxTelemetryPage = "QuerySandboxTelemetryPage";
    public const string QueryUnifiedBehaviorPage = "QueryUnifiedBehaviorPage";
    public const string GetUnifiedBehaviorEvidence = "GetUnifiedBehaviorEvidence";
    public const string GetProcessIcons = "GetProcessIcons";
    public const string QuerySandboxTimeline = "QuerySandboxTimeline";
    public const string GetDetectionAnalysis = "GetDetectionAnalysis";
    public const string GetDetectionReport = "GetDetectionReport";
    public const string GenerateReport = "GenerateReport";
    public const string ListRulePacks = "ListRulePacks";
    public const string GetRulePackPreview = "GetRulePackPreview";
    public const string ToggleRulePack = "ToggleRulePack";
    public const string ImportCustomRulePack = "ImportCustomRulePack";
    public const string DeleteCustomRulePack = "DeleteCustomRulePack";
    public const string ListModelProfiles = "ListModelProfiles";
    public const string SaveModelProfile = "SaveModelProfile";
    public const string DeleteModelProfile = "DeleteModelProfile";
    public const string TestModelConnection = "TestModelConnection";
    public const string GetUserAiPreferences = "GetUserAiPreferences";
    public const string SaveUserAiPreferences = "SaveUserAiPreferences";
    public const string RunOfflineDiskScan = "RunOfflineDiskScan";
    public const string EndSandboxAnalysis = "EndSandboxAnalysis";
    public const string ExtractArtifacts = "ExtractArtifacts";
    public const string DumpProcessMemory = "DumpProcessMemory";
    public const string DeleteSandboxTelemetry = "DeleteSandboxTelemetry";
    public const string RenameSandboxTelemetry = "RenameSandboxTelemetry";
    public const string ExportBehaviorReport = "ExportBehaviorReport";
    public const string GrantAdminSession = "GrantAdminSession";
    public const string RevokeAdminSession = "RevokeAdminSession";
    public const string StageVerifiedUpdatePackage = "StageVerifiedUpdatePackage";
    public const string CancelLaunchOperation = "CancelLaunchOperation";
    public const string UnmountSessionShare = "UnmountSessionShare";
    public const string GetHostPrerequisites = "GetHostPrerequisites";
    public const string RemediateHostPrerequisites = "RemediateHostPrerequisites";
    public const string GetHostRemediationProgress = "GetHostRemediationProgress";
    public const string RequestSystemRestart = "RequestSystemRestart";
    public const string ExecCommand = "ExecCommand";
    public const string ExecJobControl = "ExecJobControl";
    public const string CopySandboxFiles = "CopySandboxFiles";
    public const string StartTemplateSoftwareJob = "StartTemplateSoftwareJob";
    public const string GetTemplateSoftwareJobProgress = "GetTemplateSoftwareJobProgress";
    public const string ModifyTemplateSoftwareJob = "ModifyTemplateSoftwareJob";
    public const string GetTemplateSoftwareIcons = "GetTemplateSoftwareIcons";
    public const string RefreshTemplateSoftwareInventory = "RefreshTemplateSoftwareInventory";
    public const string GuiCommand = "GuiCommand";
    public const string UpsertSandboxApp = "UpsertSandboxApp";
    public const string DeleteSandboxApp = "DeleteSandboxApp";
}

public static class IpcErrorCodes
{
    public const string ElevationRequired = "ElevationRequired";
    public const string UnauthorizedClient = "UnauthorizedClient";
    public const string AccessDenied = "AccessDenied";
    public const string Plan9RestartRequired = "Plan9RestartRequired";
    public const string SavedStateBlocksPlan9 = "SavedStateBlocksPlan9";
    public const string SensitivePathBlocked = "SensitivePathBlocked";
    public const string SingleFileReadWriteUnsupported = "SingleFileReadWriteUnsupported";
    public const string OperationCanceled = "OperationCanceled";
    public const string HostEnvironmentNotReady = "HostEnvironmentNotReady";
    public const string NotFound = "NotFound";
    public const string PreconditionFailed = "PreconditionFailed";
    public const string InvalidArgument = "InvalidArgument";
    public const string Conflict = "Conflict";
    public const string Busy = "Busy";
    public const string Timeout = "Timeout";
    public const string PayloadTooLarge = "PayloadTooLarge";
    public const string GuiSessionNotActive = "GuiSessionNotActive";
    public const string ClipboardPolicyConflict = "ClipboardPolicyConflict";
    public const string StaleElementRef = "StaleElementRef";
    public const string GuiHelperUnavailable = "GuiHelperUnavailable";
    public const string FocusFailed = "FocusFailed";
    public const string DesktopLocked = "DesktopLocked";
    public const string GuestElevationRequired = "GuestElevationRequired";
    public const string SandboxRestarting = "SandboxRestarting";
    public const string InternalError = "InternalError";
}

public static class GuestControlCommands
{
    public const string Ping = "Ping";
    public const string MountPlan9Share = "MountPlan9Share";
    public const string UnmountPlan9Share = "UnmountPlan9Share";
    public const string ReceiveFile = "ReceiveFile";
    public const string PrepareDirectoryCopy = "PrepareDirectoryCopy";
    public const string CleanupPartialPath = "CleanupPartialPath";
    public const string GetVolumeFreeBytes = "GetVolumeFreeBytes";
    public const string ReadFile = "ReadFile";
    public const string LaunchProcess = "LaunchProcess";
    public const string GetActiveProcesses = "GetActiveProcesses";
    public const string GetTelemetry = "GetTelemetry";
    public const string ConfigureTelemetry = "ConfigureTelemetry";
    public const string DumpProcessMemory = "DumpProcessMemory";
    public const string FlushVolumes = "FlushVolumes";
    public const string UpgradeAgent = "UpgradeAgent";
    public const string GetDiagnostics = "GetDiagnostics";
    public const string CheckFileSha256 = "CheckFileSha256";
    public const string ConfigureVpnTunnel = "ConfigureVpnTunnel";
    public const string PrepareGpuDrivers = "PrepareGpuDrivers";
    public const string CleanupGpuDrivers = "CleanupGpuDrivers";
    public const string VerifyGpuReady = "VerifyGpuReady";
    public const string BootstrapSessionKey = "BootstrapSessionKey";
    public const string ConfigureClipboardPolicy = "ConfigureClipboardPolicy";
    public const string ConfigureWindowsSecurityPolicy = "ConfigureWindowsSecurityPolicy";
    public const string ShutdownGuest = "ShutdownGuest";
    public const string ExecCommandStream = "ExecCommandStream";
    public const string ExecJobControl = "ExecJobControl";
    public const string InspectPath = "InspectPath";
    public const string EnsureWinGetReady = "EnsureWinGetReady";
    public const string RunWinGetPackageOp = "RunWinGetPackageOp";
    public const string ScanInstalledSoftware = "ScanInstalledSoftware";
    public const string GuiCommand = "GuiCommand";
    public const string PrepareForSaveState = "PrepareForSaveState";
    public const string TelemetryStream = "TelemetryStream";
    public const string DeployHookBinaries = "DeployHookBinaries";
    public const string ResolveAppLaunchTarget = "ResolveAppLaunchTarget";
    public const string GetRuntimeMetrics = "GetRuntimeMetrics";
}

public static class ExecStreamFrameTypes
{
    public const string Started = "Started";
    public const string Stdout = "Stdout";
    public const string Stderr = "Stderr";
    public const string Stdin = "Stdin";
    public const string StdinEof = "StdinEof";
    public const string Cancel = "Cancel";
    public const string Exited = "Exited";
    public const string Error = "Error";
}

public static class ExecJobActions
{
    public const string List = "list";
    public const string Status = "status";
    public const string Wait = "wait";
    public const string Kill = "kill";
}

public static class ExecShellModes
{
    public const string Cmd = "cmd";
    public const string PowerShell = "powershell";
    public const string Pwsh = "pwsh";
}

public static class ExecJobStatuses
{
    public const string Running = "running";
    public const string Completed = "completed";
    public const string TimedOut = "timed-out";
    public const string Canceled = "canceled";
    public const string Failed = "failed";
}

public static class CopyDirections
{
    public const string ToSandbox = "to-sandbox";
    public const string FromSandbox = "from-sandbox";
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
    TelemetryPageQueryRequest? TelemetryPageQuery = null,
    int? TargetProcessId = null,
    StageUpdatePackageRequest? StageUpdatePackage = null,
    string? OperationId = null,
    string? ShareId = null,
    HostRemediationActions? RemediationActions = null,
    ExecCommandRequest? ExecCommand = null,
    ExecJobControlRequest? ExecJobControl = null,
    CopySandboxFilesRequest? CopySandboxFiles = null,
    StartTemplateSoftwareJobRequest? StartTemplateSoftwareJob = null,
    ModifyTemplateSoftwareJobRequest? ModifyTemplateSoftwareJob = null,
    GuiCommandRequest? GuiCommand = null,
    long? BeforeActivityId = null,
    long? BeforeActivityTimestampUtcMs = null,
    long? AfterActivityRevision = null,
    int? ActivityLimit = null,
    ActivityFilterMode? ActivityFilter = null,
    ActivityCategory? ActivityCategoryFilter = null,
    ActivitySeverity? ActivitySeverityFilter = null,
    RecordClientActivityRequest? RecordClientActivity = null,
    string? IfNoneMatchEtag = null,
    GetProcessIconsRequest? ProcessIcons = null,
    SandboxTimelineRequest? SandboxTimeline = null,
    DetectionAnalysisRequest? DetectionAnalysis = null,
    DetectionReportRequest? DetectionReport = null,
    ToggleRulePackRequest? ToggleRulePack = null,
    GetRulePackPreviewRequest? RulePackPreview = null,
    ImportCustomRulePackRequest? ImportCustomRulePack = null,
    DeleteCustomRulePackRequest? DeleteCustomRulePack = null,
    SaveModelProfileRequest? SaveModelProfile = null,
    DeleteModelProfileRequest? DeleteModelProfile = null,
    TestModelConnectionRequest? TestModelConnection = null,
    SaveUserAiPreferencesRequest? SaveUserAiPreferences = null,
    bool? KeepTelemetry = null,
    DeleteTelemetryRequest? DeleteTelemetry = null,
    RenameTelemetryRequest? RenameTelemetry = null,
    ExportBehaviorReportRequest? ExportBehaviorReport = null,
    UnifiedBehaviorPageRequest? UnifiedBehaviorPageQuery = null,
    UnifiedBehaviorEvidenceRequest? UnifiedBehaviorEvidenceQuery = null,
    bool? StartInBackground = null,
    SandboxAppEntry? AppEntry = null,
    string? AppId = null);

public sealed record RecordClientActivityRequest(
    ActivityCategory Category,
    ActivitySeverity Severity,
    string Title,
    string? Detail = null,
    string? TargetId = null,
    string? TitleKey = null,
    IReadOnlyList<string>? TitleArgs = null,
    string? DetailKey = null,
    IReadOnlyList<string>? DetailArgs = null);

public sealed record ExecCommandRequest(
    string SandboxId,
    IReadOnlyList<string> CommandArgs,
    string? Shell = null,
    string? WorkingDirectory = null,
    IReadOnlyList<string>? EnvironmentVariables = null,
    bool Elevated = false,
    bool StdinEnabled = false,
    int? TimeoutSeconds = null,
    int MaxOutputKb = 1024,
    bool Detach = false);

public sealed record ExecJobControlRequest(
    string SandboxId,
    string Action,
    string? ExecutionId = null,
    int? TimeoutSeconds = null);

public sealed record ExecJobInfo(
    string ExecutionId,
    int GuestPid,
    string Status,
    string CommandDisplay,
    string WorkingDirectory,
    string UserContext,
    DateTimeOffset StartedAtUtc,
    DateTimeOffset? CompletedAtUtc = null,
    long DurationMs = 0,
    int? ExitCode = null,
    bool TimedOut = false,
    bool Canceled = false,
    string? StdoutBase64 = null,
    string? StderrBase64 = null,
    long StdoutBytes = 0,
    long StderrBytes = 0,
    bool StdoutTruncated = false,
    bool StderrTruncated = false,
    IReadOnlyList<string>? Warnings = null);

public sealed record ExecJobControlResponse(
    string SandboxId,
    string SandboxName,
    string Action,
    IReadOnlyList<ExecJobInfo>? Jobs = null,
    ExecJobInfo? Job = null,
    bool? Killed = null,
    bool TimedOut = false);

public sealed record CopySandboxFilesRequest(
    string SandboxId,
    string Direction,
    string SourcePath,
    string DestinationPath,
    bool Overwrite = false,
    int MaxTotalMb = 256);

public sealed record CopySandboxFilesResponse(
    string SandboxId,
    string SandboxName,
    string Direction,
    string SourcePath,
    string DestinationPath,
    bool IsDirectory,
    int FilesCopied,
    int DirectoriesCreated,
    long BytesTransferred,
    int SkippedReparsePoints = 0,
    string? Sha256 = null,
    long DurationMs = 0,
    IReadOnlyList<string>? Warnings = null);

public sealed record ExecStreamFrame(
    string Type,
    string? ExecutionId = null,
    int? GuestPid = null,
    string? WorkingDirectory = null,
    string? UserContext = null,
    string? DataBase64 = null,
    int? ExitCode = null,
    bool TimedOut = false,
    bool Canceled = false,
    string? Status = null,
    DateTimeOffset? StartedAtUtc = null,
    DateTimeOffset? CompletedAtUtc = null,
    long? DurationMs = null,
    long? StdoutBytes = null,
    long? StderrBytes = null,
    bool StdoutTruncated = false,
    bool StderrTruncated = false,
    string? ErrorCode = null,
    string? ErrorMessage = null,
    IReadOnlyList<string>? Warnings = null);

public sealed record GuestExecStartRequest(
    string ExecutionId,
    IReadOnlyList<string> CommandArgs,
    string? Shell = null,
    string? WorkingDirectory = null,
    IReadOnlyList<string>? EnvironmentVariables = null,
    bool Elevated = false,
    bool StdinEnabled = false,
    int? TimeoutSeconds = null,
    int MaxOutputKb = 1024,
    bool Detach = false,
    string? GuestUsername = null,
    string? GuestPassword = null,
    IReadOnlyList<string>? ExcludedGuestPrefixes = null);

public sealed record GuestPathInspectEntry(
    string RelativePath,
    bool IsDirectory,
    long SizeBytes,
    long LastWriteTimeUtcTicks = 0);

public sealed record GuestPathInspectResult(
    bool Exists,
    bool IsDirectory,
    bool IsReparsePoint,
    string ResolvedPath,
    long FileSizeBytes = 0,
    int SkippedReparsePoints = 0,
    bool Truncated = false,
    IReadOnlyList<GuestPathInspectEntry>? Entries = null);

public sealed record LaunchSandboxRequest(
    string? TargetPath,
    string? Arguments,
    LifecycleMode LifecycleMode,
    string? SandboxId = null,
    string? TemplateId = null,
    NetworkIsolationMode? NetworkOverride = null,
    bool ForceHostInstalledRun = false,
    NetworkProfileConfig? CustomNetworkProfile = null,
    IReadOnlyList<string>? AdditionalTargetPaths = null,
    ClipboardMode? ClipboardOverride = null,
    bool? BehaviorMonitoringOverride = null,
    GpuMode? GpuModeOverride = null,
    FileDeliveryMode DeliveryMode = FileDeliveryMode.Auto,
    IReadOnlyList<TargetDeliveryEntry>? TargetEntries = null,
    bool RestartForPlan9IfNeeded = false,
    string? OperationId = null,
    string? GpuDeviceInterfacePathOverride = null,
    bool? ApiHookingOverride = null,
    bool StartInBackground = false,
    string? AppId = null,
    GuestLaunchDescriptor? GuestAppLaunch = null,
    string? AppWingetId = null,
    string? AppDisplayName = null,
    string? CustomSandboxName = null,
    string? BorderAccentHexOverride = null);

public sealed record BuildBaseImageRequest(
    string IsoPath,
    int ImageIndex,
    string Name);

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
    BuildProgressInfo? TemplateBuildProgress = null,
    long? CompactedSavedBytes = null,
    bool RequiresRestart = false,
    string? WarningMessage = null,
    IReadOnlyList<string>? LiveAppliedChanges = null,
    IReadOnlyList<string>? HostNetworkAdapters = null,
    IReadOnlyList<HostVpnAdapterInfo>? HostVpnAdapters = null,
    IReadOnlyList<ActivityLogEntry>? ActivityEntries = null,
    string? DiagnosticBundlePath = null,
    SandboxTelemetrySnapshot? Telemetry = null,
    string? ExtractedArtifactPath = null,
    string? MemoryDumpPath = null,
    string? ActiveLaunchPhase = null,
    TelemetrySummaryResponse? TelemetrySummary = null,
    TelemetryOverviewResponse? TelemetryOverview = null,
    TelemetryPageResponse? TelemetryPage = null,
    string? ErrorCode = null,
    bool HasAdminAccess = false,
    bool HasOtherUsersResources = false,
    bool HasOtherUsersRunningSandboxes = false,
    bool HasActiveTemplateMaintenance = false,
    bool HasRestartingTemplateMaintenance = false,
    string? StagedUpdateInstallerPath = null,
    string? DiagnosticRedactionKey = null,
    IReadOnlyList<CopyProgressInfo>? ActiveCopyOperations = null,
    bool IsHostEnvironmentReady = true,
    bool IsHostOsSupported = true,
    bool IsHostRebootPending = false,
    bool IsHostRemediationInProgress = false,
    HostPrerequisiteReport? HostPrerequisites = null,
    HostRemediationProgress? HostRemediationProgress = null,
    string? ServiceVersion = null,
    ExecJobControlResponse? ExecJobControl = null,
    CopySandboxFilesResponse? CopySandboxFiles = null,
    TemplateSoftwareJobState? TemplateSoftwareJob = null,
    TemplateSoftwareIconsResponse? TemplateSoftwareIcons = null,
    GuiCommandResponse? GuiResult = null,
    bool HasMoreActivityEntries = false,
    long? LatestActivityRevision = null,
    bool ActivityResetRequired = false,
    ActivityLogEntry? ActivityEntry = null,
    GetProcessIconsResponse? ProcessIcons = null,
    SandboxTimelineResponse? SandboxTimeline = null,
    DetectionAnalysisResponse? DetectionAnalysis = null,
    DetectionReportResponse? DetectionReport = null,
    ListRulePacksResponse? RulePacks = null,
    RulePackInfo? RulePack = null,
    RulePackPreviewResponse? RulePackPreview = null,
    ListModelProfilesResponse? ModelProfiles = null,
    ModelProfileSummaryDto? ModelProfile = null,
    TestModelConnectionResponse? ModelConnectionTest = null,
    UserAiPreferencesDto? UserAiPreferences = null,
    DeleteTelemetryResult? DeleteTelemetryResult = null,
    string? ExportedReportPath = null,
    UnifiedBehaviorPageResponse? UnifiedBehaviorPage = null,
    UnifiedBehaviorEvidenceResponse? UnifiedBehaviorEvidence = null,
    SandboxAppEntry? AppEntry = null,
    SandboxRuntimeMetrics? RuntimeMetrics = null,
    IReadOnlyList<string>? EditingTemplateIds = null);

public sealed record GuestRuntimeMetricsSnapshot(
    ulong CpuIdleTicks,
    ulong CpuKernelTicks,
    ulong CpuUserTicks,
    ulong MemoryUsedBytes,
    ulong MemoryTotalBytes,
    int TotalOsProcessCount,
    int ActiveNetworkConnections,
    ulong GuestDiskFreeBytes,
    ulong GuestDiskTotalBytes,
    ulong DiskReadBytesTotal,
    ulong DiskWriteBytesTotal);

public sealed record SandboxRuntimeMetrics(
    string SandboxId,
    bool IsRunning,
    DateTimeOffset SampledAtUtc,
    DateTimeOffset? StartedAtUtc,
    int ProcessorCount,
    int MemoryLimitMb,
    double? CpuPercent,
    ulong? MemoryUsedBytes,
    ulong? MemoryTotalBytes,
    int ActiveProcessCount,
    int? TotalOsProcessCount,
    int ActiveWindowCount,
    int? ActiveNetworkConnections,
    double? NetworkRxBytesPerSec,
    double? NetworkTxBytesPerSec,
    ulong? NetworkTotalRxBytes,
    ulong? NetworkTotalTxBytes,
    double? DiskReadBytesPerSec,
    double? DiskWriteBytesPerSec,
    long ActiveVhdxBytes,
    long SnapshotsTotalBytes,
    long SavedStateBytes,
    ulong? GuestDiskFreeBytes,
    ulong? GuestDiskTotalBytes,
    bool HasGuestMetrics,
    bool IsGuestMetricsSupported);

public sealed record BuildProgressInfo(
    string OperationId,
    string Stage,
    int PercentComplete,
    bool IsCompleted,
    string? ErrorMessage = null,
    string? StageKey = null,
    IReadOnlyList<string>? StageArgs = null,
    IReadOnlyList<BuildStepProgress>? CompletedSteps = null,
    string? TargetName = null,
    string? TargetId = null);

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
    bool? DebugLoggingEnabled = null,
    bool? VpnTunnelEnabled = null,
    int? VpnMtu = null,
    string? VpnTunnelExecutablePath = null,
    string? VpnAdapterName = null,
    string? ExpectedGpuDriverHash = null,
    string? SessionKeyBase64 = null,
    bool? RestrictGuestToHostClipboard = null,
    bool UseVirtualPlan9Auth = false,
    long? LastWriteTimeUtcTicks = null,
    bool SkipFlush = false,
    bool SkipAclUpdate = false,
    IReadOnlyList<string>? RelativeDirectories = null,
    long? AfterProcessRevision = null,
    bool RejectReparsePoints = false,
    bool FailIfExists = false,
    IReadOnlyList<string>? ExcludedGuestPrefixes = null,
    GuestExecStartRequest? ExecStart = null,
    ExecJobControlRequest? ExecJobControl = null,
    bool EnumerateChildren = false,
    int MaxInspectDepth = 64,
    int MaxInspectEntries = 10000,
    GuestWinGetBootstrapRequest? WinGetBootstrap = null,
    GuestSoftwareOpRequest? SoftwareOp = null,
    GuestSoftwareScanRequest? SoftwareScan = null,
    GuiCommandRequest? GuiCommand = null,
    bool? EnableApiHooking = null,
    string? HookArchitecture = null,
    string? HookStagingDirectory = null,
    string? HookStagedFileName = null,
    IReadOnlyList<string>? WatchServiceNames = null,
    IReadOnlyList<string>? WatchScheduledTaskNames = null,
    IReadOnlyList<string>? WatchPersistentPaths = null,
    bool? ResetTelemetry = null,
    bool? DisableWindowsSecurity = null,
    ResolveGuestAppLaunchRequest? ResolveAppLaunch = null,
    bool? SkipNetworkConnections = null);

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
    string? DiagnosticsLog = null,
    string? FileSha256 = null,
    bool? FileExists = null,
    bool? VpnTunnelActive = null,
    string? AgentInstanceId = null,
    bool? GpuReady = null,
    string? GpuStatusDetail = null,
    int? AuthProtocolVersion = null,
    bool? SupportsAuthenticatedVirtualPlan9 = null,
    bool? SupportsStreamingDirectoryCopy = null,
    long? FreeBytes = null,
    string? GuestUserProfilePath = null,
    bool? SupportsExecStream = null,
    int? ActiveExecCount = null,
    ExecJobControlResponse? ExecJobResult = null,
    GuestPathInspectResult? PathInspect = null,
    string? ErrorCode = null,
    GuestWinGetReadyResult? WinGetReady = null,
    GuestSoftwareOpResult? SoftwareOpResult = null,
    GuestInstalledSoftwareScanResult? InstalledSoftwareScan = null,
    bool? SupportsGuiAutomation = null,
    GuiCommandResponse? GuiResult = null,
    bool? HasInteractiveUserSession = null,
    bool? RdpListenerReady = null,
    bool? InteractiveSessionDisconnected = null,
    bool? SupportsTelemetryStream = null,
    bool? SupportsApiHooking = null,
    bool? TamperProtectionActive = null,
    bool? OsShutdownPending = null,
    IReadOnlyList<string>? GuestInstalledLanguages = null,
    string? GuestDefaultKeyboardLayout = null,
    ResolveGuestAppLaunchResult? ResolvedAppLaunch = null,
    bool? SupportsRuntimeMetrics = null,
    GuestRuntimeMetricsSnapshot? RuntimeMetrics = null);

public sealed record GuestSessionPrimeBootstrap(
    int WorkerProcessId,
    long WorkerCreationTimeUtcTicks,
    string? ErrorMessage = null);

public sealed record GuestSessionPrimeRequest(
    string SandboxId,
    int LocalRdpTunnelPort,
    string GuestUsername,
    string ProtectedPasswordBase64,
    int TimeoutMs = 60_000,
    bool UseRailMode = false,
    int PostLoginSettleMs = 2_000,
    int? RailReadyDisconnectDelayMs = null,
    int? DesktopWidth = null,
    int? DesktopHeight = null,
    uint? DesktopScalePercent = null,
    uint? DeviceScalePercent = null,
    IReadOnlyList<string>? GuestInstalledLanguages = null,
    string? GuestDefaultKeyboardLayout = null,
    string? KeyboardLayoutStr = null);

public sealed record GuestSessionPrimeResult(
    bool Success,
    int? DisconnectReason = null,
    int? ExtendedDisconnectReason = null,
    string? ErrorMessage = null);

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
[JsonSerializable(typeof(DeleteTelemetryRequest))]
[JsonSerializable(typeof(DeleteTelemetryResult))]
[JsonSerializable(typeof(RenameTelemetryRequest))]
[JsonSerializable(typeof(ExportBehaviorReportRequest))]
[JsonSerializable(typeof(BuildProgressInfo))]
[JsonSerializable(typeof(BuildStepProgress))]
[JsonSerializable(typeof(IReadOnlyList<BuildStepProgress>))]
[JsonSerializable(typeof(ActivityLogEntry))]
[JsonSerializable(typeof(IReadOnlyList<ActivityLogEntry>))]
[JsonSerializable(typeof(ActivityFilterMode))]
[JsonSerializable(typeof(RecordClientActivityRequest))]
[JsonSerializable(typeof(string[]))]
[JsonSerializable(typeof(TelemetryStaticCapabilityDto))]
[JsonSerializable(typeof(IReadOnlyList<TelemetryStaticCapabilityDto>))]
[JsonSerializable(typeof(TelemetryStaticProfileDto))]
[JsonSerializable(typeof(TelemetryProcessRecord))]
[JsonSerializable(typeof(TelemetryArtifactRecord))]
[JsonSerializable(typeof(TelemetryFileEvent))]
[JsonSerializable(typeof(TelemetryRegistryEvent))]
[JsonSerializable(typeof(TelemetryNetworkEvent))]
[JsonSerializable(typeof(TelemetryApiEvent))]
[JsonSerializable(typeof(IReadOnlyList<TelemetryApiEvent>))]
[JsonSerializable(typeof(TelemetrySecuritySignal))]
[JsonSerializable(typeof(IReadOnlyList<TelemetrySecuritySignal>))]
[JsonSerializable(typeof(TelemetryHealthMetric))]
[JsonSerializable(typeof(IReadOnlyList<TelemetryHealthMetric>))]
[JsonSerializable(typeof(TelemetryTrustLevel))]
[JsonSerializable(typeof(TelemetrySignalSeverity))]
[JsonSerializable(typeof(SandboxTelemetrySnapshot))]
[JsonSerializable(typeof(TelemetrySummaryResponse))]
[JsonSerializable(typeof(TelemetrySandboxOverviewItem))]
[JsonSerializable(typeof(IReadOnlyList<TelemetrySandboxOverviewItem>))]
[JsonSerializable(typeof(TelemetryOverviewResponse))]
[JsonSerializable(typeof(TelemetryPageQueryRequest))]
[JsonSerializable(typeof(TelemetryFilterGroup))]
[JsonSerializable(typeof(TelemetryFilterCondition))]
[JsonSerializable(typeof(IReadOnlyList<TelemetryFilterCondition>))]
[JsonSerializable(typeof(TelemetryPageResponse))]
[JsonSerializable(typeof(UnifiedBehaviorDomain))]
[JsonSerializable(typeof(UnifiedSourceMask))]
[JsonSerializable(typeof(UnifiedBehaviorEventDto))]
[JsonSerializable(typeof(IReadOnlyList<UnifiedBehaviorEventDto>))]
[JsonSerializable(typeof(UnifiedBehaviorEvidenceRef))]
[JsonSerializable(typeof(IReadOnlyList<UnifiedBehaviorEvidenceRef>))]
[JsonSerializable(typeof(UnifiedBehaviorPageRequest))]
[JsonSerializable(typeof(UnifiedBehaviorPageResponse))]
[JsonSerializable(typeof(UnifiedBehaviorEvidenceRequest))]
[JsonSerializable(typeof(UnifiedBehaviorEvidenceResponse))]
[JsonSerializable(typeof(GuestTelemetryBatch))]
[JsonSerializable(typeof(TelemetryProcessCpuDelta))]
[JsonSerializable(typeof(IReadOnlyList<TelemetryProcessCpuDelta>))]
[JsonSerializable(typeof(TelemetryCategoryDropDelta))]
[JsonSerializable(typeof(GetProcessIconsRequest))]
[JsonSerializable(typeof(GetProcessIconsResponse))]
[JsonSerializable(typeof(SandboxTimelineRequest))]
[JsonSerializable(typeof(TimelineProcessSpanDto))]
[JsonSerializable(typeof(IReadOnlyList<TimelineProcessSpanDto>))]
[JsonSerializable(typeof(TimelineDensityBucketDto))]
[JsonSerializable(typeof(IReadOnlyList<TimelineDensityBucketDto>))]
[JsonSerializable(typeof(TimelineEventDto))]
[JsonSerializable(typeof(IReadOnlyList<TimelineEventDto>))]
[JsonSerializable(typeof(SandboxTimelineResponse))]
[JsonSerializable(typeof(AstaRuleLayer))]
[JsonSerializable(typeof(DetectionVerdict))]
[JsonSerializable(typeof(DetectionReportKind))]
[JsonSerializable(typeof(ModelProtocolKind))]
[JsonSerializable(typeof(ModelRoleKind))]
[JsonSerializable(typeof(ModelEndpointClass))]
[JsonSerializable(typeof(DetectionRadarAxisDto))]
[JsonSerializable(typeof(IReadOnlyList<DetectionRadarAxisDto>))]
[JsonSerializable(typeof(DetectionAnalysisRequest))]
[JsonSerializable(typeof(DetectionSliceDriverDto))]
[JsonSerializable(typeof(IReadOnlyList<DetectionSliceDriverDto>))]
[JsonSerializable(typeof(DetectionSliceDto))]
[JsonSerializable(typeof(IReadOnlyList<DetectionSliceDto>))]
[JsonSerializable(typeof(DetectionFindingDto))]
[JsonSerializable(typeof(IReadOnlyList<DetectionFindingDto>))]
[JsonSerializable(typeof(DetectionAttckHitDto))]
[JsonSerializable(typeof(IReadOnlyList<DetectionAttckHitDto>))]
[JsonSerializable(typeof(DetectionAnalysisResponse))]
[JsonSerializable(typeof(DetectionReportRequest))]
[JsonSerializable(typeof(DetectionReportKpiDto))]
[JsonSerializable(typeof(DetectionReportSectionDto))]
[JsonSerializable(typeof(IReadOnlyList<DetectionReportSectionDto>))]
[JsonSerializable(typeof(DetectionReportDto))]
[JsonSerializable(typeof(IReadOnlyList<DetectionReportDto>))]
[JsonSerializable(typeof(DetectionReportResponse))]
[JsonSerializable(typeof(RulePackInfo))]
[JsonSerializable(typeof(IReadOnlyList<RulePackInfo>))]
[JsonSerializable(typeof(ListRulePacksResponse))]
[JsonSerializable(typeof(ToggleRulePackRequest))]
[JsonSerializable(typeof(GetRulePackPreviewRequest))]
[JsonSerializable(typeof(RulePackPreviewResponse))]
[JsonSerializable(typeof(ImportCustomRulePackRequest))]
[JsonSerializable(typeof(DeleteCustomRulePackRequest))]
[JsonSerializable(typeof(ModelProfileSummaryDto))]
[JsonSerializable(typeof(IReadOnlyList<ModelProfileSummaryDto>))]
[JsonSerializable(typeof(ListModelProfilesResponse))]
[JsonSerializable(typeof(SaveModelProfileRequest))]
[JsonSerializable(typeof(DeleteModelProfileRequest))]
[JsonSerializable(typeof(TestModelConnectionRequest))]
[JsonSerializable(typeof(TestModelConnectionResponse))]
[JsonSerializable(typeof(UserAiPreferencesDto))]
[JsonSerializable(typeof(SaveUserAiPreferencesRequest))]
[JsonSerializable(typeof(AppActivationMessage))]
[JsonSerializable(typeof(GuestControlRequest))]
[JsonSerializable(typeof(GuestControlResponse))]
[JsonSerializable(typeof(HostVpnAdapterInfo))]
[JsonSerializable(typeof(IReadOnlyList<HostVpnAdapterInfo>))]
[JsonSerializable(typeof(StageUpdatePackageRequest))]
[JsonSerializable(typeof(FileDeliveryMode))]
[JsonSerializable(typeof(HostProxyMode))]
[JsonSerializable(typeof(TargetDeliveryEntry))]
[JsonSerializable(typeof(IReadOnlyList<TargetDeliveryEntry>))]
[JsonSerializable(typeof(SessionMountInfo))]
[JsonSerializable(typeof(IReadOnlyList<SessionMountInfo>))]
[JsonSerializable(typeof(CopyProgressInfo))]
[JsonSerializable(typeof(IReadOnlyList<CopyProgressInfo>))]
[JsonSerializable(typeof(HostPrerequisiteItem))]
[JsonSerializable(typeof(IReadOnlyList<HostPrerequisiteItem>))]
[JsonSerializable(typeof(HostPrerequisiteReport))]
[JsonSerializable(typeof(HostRemediationProgress))]
[JsonSerializable(typeof(HostRebootPendingMarker))]
[JsonSerializable(typeof(ExecCommandRequest))]
[JsonSerializable(typeof(ExecJobControlRequest))]
[JsonSerializable(typeof(ExecJobInfo))]
[JsonSerializable(typeof(IReadOnlyList<ExecJobInfo>))]
[JsonSerializable(typeof(ExecJobControlResponse))]
[JsonSerializable(typeof(CopySandboxFilesRequest))]
[JsonSerializable(typeof(CopySandboxFilesResponse))]
[JsonSerializable(typeof(ExecStreamFrame))]
[JsonSerializable(typeof(GuestExecStartRequest))]
[JsonSerializable(typeof(GuestPathInspectEntry))]
[JsonSerializable(typeof(IReadOnlyList<GuestPathInspectEntry>))]
[JsonSerializable(typeof(GuestPathInspectResult))]
[JsonSerializable(typeof(TemplateSoftwareSource))]
[JsonSerializable(typeof(TemplateSoftwareOperationKind))]
[JsonSerializable(typeof(TemplateSoftwareJobItemStatus))]
[JsonSerializable(typeof(TemplateSoftwareJobPhase))]
[JsonSerializable(typeof(TemplateSoftwareEntry))]
[JsonSerializable(typeof(IReadOnlyList<TemplateSoftwareEntry>))]
[JsonSerializable(typeof(TemplateSoftwareOperationRequest))]
[JsonSerializable(typeof(IReadOnlyList<TemplateSoftwareOperationRequest>))]
[JsonSerializable(typeof(StartTemplateSoftwareJobRequest))]
[JsonSerializable(typeof(ModifyTemplateSoftwareJobRequest))]
[JsonSerializable(typeof(TemplateSoftwareJobItemState))]
[JsonSerializable(typeof(IReadOnlyList<TemplateSoftwareJobItemState>))]
[JsonSerializable(typeof(TemplateSoftwareJobState))]
[JsonSerializable(typeof(TemplateSoftwareIconEntry))]
[JsonSerializable(typeof(IReadOnlyList<TemplateSoftwareIconEntry>))]
[JsonSerializable(typeof(TemplateSoftwareIconsResponse))]
[JsonSerializable(typeof(GuestWinGetBootstrapRequest))]
[JsonSerializable(typeof(GuestWinGetReadyResult))]
[JsonSerializable(typeof(GuestSoftwareOpRequest))]
[JsonSerializable(typeof(GuestSoftwareOpResult))]
[JsonSerializable(typeof(GuestSoftwareScanRequest))]
[JsonSerializable(typeof(GuestInstalledSoftwareScanResult))]
[JsonSerializable(typeof(GuiRect))]
[JsonSerializable(typeof(GuiPoint))]
[JsonSerializable(typeof(GuiWindowInfo))]
[JsonSerializable(typeof(IReadOnlyList<GuiWindowInfo>))]
[JsonSerializable(typeof(GuiElementNode))]
[JsonSerializable(typeof(IReadOnlyList<GuiElementNode>))]
[JsonSerializable(typeof(GuiScreenshotInfo))]
[JsonSerializable(typeof(GuiUacPromptInfo))]
[JsonSerializable(typeof(GuiCommandRequest))]
[JsonSerializable(typeof(GuiCommandResponse))]
[JsonSerializable(typeof(GuestSessionPrimeBootstrap))]
[JsonSerializable(typeof(GuestSessionPrimeRequest))]
[JsonSerializable(typeof(GuestSessionPrimeResult))]
[JsonSerializable(typeof(GuestAppLaunchKind))]
[JsonSerializable(typeof(GuestAppLaunchTarget))]
[JsonSerializable(typeof(AppLaunchModePreference))]
[JsonSerializable(typeof(AppReclickPreference))]
[JsonSerializable(typeof(SandboxAppEntry))]
[JsonSerializable(typeof(IReadOnlyList<SandboxAppEntry>))]
[JsonSerializable(typeof(ResolveGuestAppLaunchRequest))]
[JsonSerializable(typeof(ResolveGuestAppLaunchResult))]
[JsonSerializable(typeof(GuestRuntimeMetricsSnapshot))]
[JsonSerializable(typeof(SandboxRuntimeMetrics))]
public sealed partial class SandvisorIpcJsonContext : JsonSerializerContext;
