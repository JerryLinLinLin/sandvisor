using Sandvisor.Core.Diagnostics;
using Sandvisor.Core.Models;

namespace Sandvisor.Cli.Infrastructure;

internal sealed record CliErrorEnvelope(
    bool Ok,
    int SchemaVersion,
    CliErrorPayload Error);

internal sealed record CliVersionDto(
    string CliVersion,
    string RuntimeVersion,
    string OsVersion,
    string OsDetail,
    int OsBuild,
    bool IsElevatedAdmin,
    bool? ServiceReachable = null,
    string? ServiceState = null,
    string? ServiceVersion = null);

internal sealed record CliRunningSandboxDto(
    string SandboxId,
    string ComputeSystemId,
    string Name,
    LifecycleMode LifecycleMode,
    SandboxInstanceState State,
    int ActiveWindowCount,
    int ActiveProcessCount,
    NetworkIsolationMode NetworkMode,
    NetworkProfileConfig? EffectiveNetwork,
    string BorderAccentHex,
    DateTimeOffset StartedAtUtc,
    string? TemplateId,
    string? MaintenanceTemplateId,
    bool UseFullDesktopRdp,
    bool CanSaveState,
    bool HasPlan9Device,
    bool IsTelemetryEnabled,
    GuestAgentHealth AgentHealth,
    bool HasGpuPv,
    bool HasPendingHardwareRestart,
    IReadOnlyList<SharedFolderRule>? ActiveSharedFolders,
    IReadOnlyList<SessionMountInfo>? ActiveSessionMounts,
    string? GuestUserProfilePath = null,
    IReadOnlyList<string>? CopiedGuestPaths = null,
    int ActiveExecCount = 0,
    bool IsApiHookingEnabled = false,
    bool IsForensicHoldActive = false)
{
    public static CliRunningSandboxDto FromRunningInfo(RunningSandboxInfo info) => new(
        SandboxId: info.SandboxId,
        ComputeSystemId: info.ComputeSystemId,
        Name: info.Name,
        LifecycleMode: info.LifecycleMode,
        State: info.State,
        ActiveWindowCount: info.ActiveWindowCount,
        ActiveProcessCount: info.ActiveProcessCount,
        NetworkMode: info.NetworkMode,
        EffectiveNetwork: info.EffectiveNetwork,
        BorderAccentHex: info.BorderAccentHex,
        StartedAtUtc: info.StartedAtUtc,
        TemplateId: info.TemplateId,
        MaintenanceTemplateId: info.MaintenanceTemplateId,
        UseFullDesktopRdp: info.UseFullDesktopRdp,
        CanSaveState: info.CanSaveState,
        HasPlan9Device: info.HasPlan9Device,
        IsTelemetryEnabled: info.IsTelemetryEnabled,
        AgentHealth: info.AgentHealth,
        HasGpuPv: info.HasGpuPv,
        HasPendingHardwareRestart: info.HasPendingHardwareRestart,
        ActiveSharedFolders: info.ActiveSharedFolders,
        ActiveSessionMounts: info.ActiveSessionMounts,
        GuestUserProfilePath: info.GuestUserProfilePath,
        CopiedGuestPaths: info.CopiedGuestPaths,
        ActiveExecCount: info.ActiveExecCount,
        IsApiHookingEnabled: info.IsApiHookingEnabled,
        IsForensicHoldActive: info.IsForensicHoldActive);
}

internal sealed record CliBaseImageDto(
    string Id,
    string Name,
    string EditionName,
    string VhdxPath,
    long VirtualSizeBytes,
    long FileSizeBytes,
    string? Architecture,
    string? ImageLanguage,
    int GuestEnvironmentVersion,
    bool IsOutdated,
    DateTimeOffset CreatedAtUtc)
{
    public static CliBaseImageDto FromRecord(BaseImageRecord record) => new(
        Id: record.Id,
        Name: record.Name,
        EditionName: record.EditionName,
        VhdxPath: record.VhdxPath,
        VirtualSizeBytes: record.VirtualSizeBytes,
        FileSizeBytes: record.FileSizeBytes,
        Architecture: record.Architecture,
        ImageLanguage: record.ImageLanguage,
        GuestEnvironmentVersion: record.GuestEnvironmentVersion,
        IsOutdated: GuestEnvironmentCompatibility.IsBaseImageOutdated(record),
        CreatedAtUtc: record.CreatedAtUtc);
}

internal sealed record CliTemplateDto(
    string Id,
    string Name,
    string Description,
    string BaseImageId,
    string VhdxPath,
    IReadOnlyList<string> InstalledSoftware,
    bool IsSealedReadOnly,
    bool IsDefault,
    bool IsOutdated,
    int TemplateEnvironmentVersion,
    long? FileSizeBytes,
    DateTimeOffset CreatedAtUtc,
    DateTimeOffset UpdatedAtUtc)
{
    public static CliTemplateDto FromRecord(
        SoftwareTemplateRecord record,
        SandvisorStateDocument? state) => new(
            Id: record.Id,
            Name: record.Name,
            Description: record.Description,
            BaseImageId: record.BaseImageId,
            VhdxPath: record.VhdxPath,
            InstalledSoftware: record.InstalledSoftware,
            IsSealedReadOnly: record.IsSealedReadOnly,
            IsDefault: state is not null
                && string.Equals(state.Settings.DefaultTemplateId, record.Id, StringComparison.OrdinalIgnoreCase),
            IsOutdated: state is not null
                ? GuestEnvironmentCompatibility.IsTemplateOutdated(state, record)
                : record.TemplateEnvironmentVersion < GuestEnvironmentCompatibility.MinimumSupportedTemplateEnvironmentVersion,
            TemplateEnvironmentVersion: record.TemplateEnvironmentVersion,
            FileSizeBytes: record.FileSizeBytes,
            CreatedAtUtc: record.CreatedAtUtc,
            UpdatedAtUtc: record.UpdatedAtUtc);
}

internal sealed record CliSnapshotDto(
    string Id,
    string Name,
    string FrozenVhdxPath,
    long? FileSizeBytes,
    DateTimeOffset CreatedAtUtc)
{
    public static CliSnapshotDto FromRecord(SnapshotRecord record) => new(
        Id: record.Id,
        Name: record.Name,
        FrozenVhdxPath: record.FrozenVhdxPath,
        FileSizeBytes: record.FileSizeBytes,
        CreatedAtUtc: record.CreatedAtUtc);
}

internal sealed record CliSandboxDto(
    string Id,
    string Name,
    string TemplateId,
    LifecycleMode LifecycleMode,
    bool IsRunning,
    SandboxInstanceState State,
    bool IsOutdated,
    bool HasSavedState,
    string ActiveVhdxPath,
    long? FileSizeBytes,
    ResourceQuotaSettings Resources,
    GpuSettings Gpu,
    NetworkProfileConfig Network,
    DeviceRedirectionSettings Redirection,
    IReadOnlyList<SharedFolderRule> SharedFolders,
    IReadOnlyList<SessionMountInfo>? ActiveSessionMounts,
    IReadOnlyList<CliSnapshotDto> Snapshots,
    string BorderAccentHex,
    bool PinnedOnHome,
    bool? EnableBehaviorMonitoring,
    string? OwnerSid,
    DateTimeOffset CreatedAtUtc,
    DateTimeOffset LastUsedAtUtc,
    CliRunningSandboxDto? Runtime = null,
    bool? EnableApiHooking = null)
{
    public static CliSandboxDto FromProfile(
        SandboxProfile profile,
        SandvisorStateDocument? state,
        RunningSandboxInfo? running,
        bool preferProfileState = false)
    {
        var snaps = new List<CliSnapshotDto>(profile.Snapshots.Count);
        for (int i = 0; i < profile.Snapshots.Count; i++)
        {
            snaps.Add(CliSnapshotDto.FromRecord(profile.Snapshots[i]));
        }

        return new CliSandboxDto(
            Id: profile.Id,
            Name: profile.Name,
            TemplateId: profile.TemplateId,
            LifecycleMode: profile.LifecycleMode,
            IsRunning: running is not null,
            State: running?.State ?? (!string.IsNullOrWhiteSpace(profile.SavedStateFilePath) ? SandboxInstanceState.SavedState : SandboxInstanceState.Stopped),
            IsOutdated: state is not null && GuestEnvironmentCompatibility.IsSandboxOutdated(state, profile),
            HasSavedState: !string.IsNullOrWhiteSpace(profile.SavedStateFilePath),
            ActiveVhdxPath: profile.ActiveVhdxPath,
            FileSizeBytes: profile.FileSizeBytes,
            Resources: profile.Resources,
            Gpu: profile.Gpu,
            Network: preferProfileState ? profile.Network : (running?.EffectiveNetwork ?? profile.Network),
            Redirection: profile.Redirection,
            SharedFolders: preferProfileState ? profile.SharedFolders : (running?.ActiveSharedFolders ?? profile.SharedFolders),
            ActiveSessionMounts: running?.ActiveSessionMounts,
            Snapshots: snaps,
            BorderAccentHex: preferProfileState ? profile.BorderAccentHex : (running?.BorderAccentHex ?? profile.BorderAccentHex),
            PinnedOnHome: profile.PinnedOnHome,
            EnableBehaviorMonitoring: preferProfileState
                ? profile.EnableBehaviorMonitoring
                : (running is not null ? running.IsTelemetryEnabled : profile.EnableBehaviorMonitoring),
            OwnerSid: profile.OwnerSid,
            CreatedAtUtc: profile.CreatedAtUtc,
            LastUsedAtUtc: profile.LastUsedAtUtc,
            Runtime: running is not null ? CliRunningSandboxDto.FromRunningInfo(running) : null,
            EnableApiHooking: preferProfileState
                ? profile.EnableApiHooking
                : (running is not null ? running.IsApiHookingEnabled : profile.EnableApiHooking));
    }

    public static CliSandboxDto FromTransientRunning(RunningSandboxInfo running) => new(
        Id: running.SandboxId,
        Name: running.Name,
        TemplateId: running.TemplateId ?? string.Empty,
        LifecycleMode: running.LifecycleMode,
        IsRunning: true,
        State: running.State,
        IsOutdated: false,
        HasSavedState: false,
        ActiveVhdxPath: string.Empty,
        FileSizeBytes: null,
        Resources: new ResourceQuotaSettings(),
        Gpu: new GpuSettings(running.HasGpuPv ? GpuMode.Default : GpuMode.Disabled),
        Network: running.EffectiveNetwork ?? new NetworkProfileConfig(running.NetworkMode),
        Redirection: running.EffectiveRedirection ?? new DeviceRedirectionSettings(),
        SharedFolders: running.ActiveSharedFolders ?? [],
        ActiveSessionMounts: running.ActiveSessionMounts,
        Snapshots: [],
        BorderAccentHex: running.BorderAccentHex,
        PinnedOnHome: false,
        EnableBehaviorMonitoring: running.IsTelemetryEnabled,
        OwnerSid: null,
        CreatedAtUtc: running.StartedAtUtc,
        LastUsedAtUtc: running.StartedAtUtc,
        Runtime: CliRunningSandboxDto.FromRunningInfo(running),
        EnableApiHooking: running.IsApiHookingEnabled);
}

internal sealed record CliStatusDto(
    string CliVersion,
    string? ServiceVersion,
    bool HasAdminAccess,
    bool IsHostEnvironmentReady,
    bool IsHostOsSupported,
    bool IsHostRebootPending,
    bool IsHostRemediationInProgress,
    bool HasOtherUsersResources,
    bool HasOtherUsersRunningSandboxes,
    bool HasActiveTemplateMaintenance,
    WarmStandbyStatus? StandbyStatus,
    int BaseImageCount,
    int TemplateCount,
    int SandboxProfileCount,
    int RunningSandboxCount,
    IReadOnlyList<CliRunningSandboxDto> RunningSandboxes,
    IReadOnlyList<CopyProgressInfo>? ActiveCopyOperations,
    BuildProgressInfo? BaseImageBuildProgress,
    BuildProgressInfo? TemplateBuildProgress,
    string? ActiveLaunchPhase);

internal sealed record CliLaunchResultDto(
    string SandboxId,
    string Name,
    SandboxInstanceState State,
    LifecycleMode LifecycleMode,
    NetworkIsolationMode NetworkMode,
    bool Attached,
    string? OperationId,
    CliRunningSandboxDto Sandbox);

internal sealed record CliSandboxListDto(
    IReadOnlyList<CliSandboxDto> Sandboxes,
    int Count,
    bool HasAdminAccess,
    bool HasOtherUsersResources);

internal sealed record CliSandboxMutationDto(
    CliSandboxDto Sandbox,
    bool RequiresRestart,
    IReadOnlyList<string>? LiveAppliedChanges);

internal sealed record CliSandboxActionDto(
    string SandboxId,
    string Action,
    bool? Attached = null,
    long? CompactedSavedBytes = null,
    CliRunningSandboxDto? Sandbox = null);

internal sealed record CliShareListDto(
    string SandboxId,
    IReadOnlyList<SharedFolderRule> ProfileShares,
    IReadOnlyList<SessionMountInfo> SessionMounts);

internal sealed record CliSnapshotListDto(
    string SandboxId,
    IReadOnlyList<CliSnapshotDto> Snapshots,
    int Count);

internal sealed record CliSnapshotActionDto(
    string SandboxId,
    string SnapshotId,
    string Action,
    CliSnapshotDto? Snapshot = null);

internal sealed record CliNetworkAdaptersDto(
    IReadOnlyList<string> Adapters,
    int Count);

internal sealed record CliVpnAdaptersDto(
    IReadOnlyList<HostVpnAdapterInfo> Adapters,
    int Count);

internal sealed record CliNetworkConfigDto(
    string SandboxId,
    NetworkProfileConfig Network,
    bool RequiresRestart,
    IReadOnlyList<string>? LiveAppliedChanges);

internal sealed record CliTelemetrySummaryDto(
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
    GuestAgentHealth AgentHealth,
    IReadOnlyList<TelemetryProcessRecord>? GraphProcesses = null,
    IReadOnlyList<TelemetryFileEvent>? GraphFiles = null,
    IReadOnlyList<TelemetryRegistryEvent>? GraphRegistry = null,
    IReadOnlyList<TelemetryNetworkEvent>? GraphNetwork = null,
    IReadOnlyDictionary<string, string>? ProcessIconsBase64 = null,
    int ApiCount = 0,
    int SecuritySignalCount = 0,
    IReadOnlyList<TelemetrySecuritySignal>? SecuritySignals = null,
    IReadOnlyList<TelemetryHealthMetric>? LatestHealthMetrics = null,
    BehaviorRuleSummary? BehaviorRules = null)
{
    internal static CliTelemetrySummaryDto From(TelemetrySummaryResponse s, bool includeGraph, bool includeIcons) =>
        new(
            SandboxId: s.SandboxId,
            SandboxName: s.SandboxName,
            IsRunning: s.IsRunning,
            IsMonitoringEnabled: s.IsMonitoringEnabled,
            CanOfflineScan: s.CanOfflineScan,
            HasOfflineScan: s.HasOfflineScan,
            LastOfflineScanUtc: s.LastOfflineScanUtc,
            LastSequence: s.LastSequence,
            DatabaseSizeBytes: s.DatabaseSizeBytes,
            ProcessCount: s.ProcessCount,
            ArtifactCount: s.ArtifactCount,
            FileCount: s.FileCount,
            RegistryCount: s.RegistryCount,
            NetworkCount: s.NetworkCount,
            HasExtractableArtifacts: s.HasExtractableArtifacts,
            AgentHealth: s.AgentHealth,
            GraphProcesses: includeGraph ? s.GraphProcesses : null,
            GraphFiles: includeGraph ? s.GraphFiles : null,
            GraphRegistry: includeGraph ? s.GraphRegistry : null,
            GraphNetwork: includeGraph ? s.GraphNetwork : null,
            ProcessIconsBase64: includeIcons ? s.ProcessIconsBase64 : null,
            ApiCount: s.ApiCount,
            SecuritySignalCount: s.SecuritySignalCount,
            SecuritySignals: s.SecuritySignals,
            LatestHealthMetrics: s.LatestHealthMetrics,
            BehaviorRules: s.BehaviorRules);
}

internal sealed record CliTelemetrySignalsDto(
    string SandboxId,
    string SandboxName,
    bool IsRunning,
    GuestAgentHealth AgentHealth,
    int SecuritySignalCount,
    IReadOnlyList<TelemetrySecuritySignal> Signals,
    IReadOnlyList<TelemetryHealthMetric>? LatestHealthMetrics = null);

internal sealed record CliTelemetryEventsDto(
    string SandboxId,
    string SandboxName,
    bool IsRunning,
    bool IsMonitoringEnabled,
    bool CanOfflineScan,
    bool HasOfflineScan,
    DateTimeOffset? LastOfflineScanUtc,
    long LastSequence,
    long DatabaseSizeBytes,
    GuestAgentHealth AgentHealth,
    IReadOnlyList<TelemetryProcessRecord> Processes,
    IReadOnlyList<TelemetryFileEvent> Files,
    IReadOnlyList<TelemetryRegistryEvent> Registry,
    IReadOnlyList<TelemetryNetworkEvent> Network,
    IReadOnlyList<TelemetryArtifactRecord>? OfflineArtifacts,
    IReadOnlyDictionary<string, string>? ProcessIconsBase64 = null,
    IReadOnlyList<TelemetryApiEvent>? ApiEvents = null,
    IReadOnlyList<TelemetrySecuritySignal>? SecuritySignals = null,
    IReadOnlyList<TelemetryHealthMetric>? HealthMetrics = null);

internal sealed record CliArtifactExtractDto(
    string SandboxId,
    string OutputZipPath);

internal sealed record CliMemoryDumpDto(
    string SandboxId,
    int ProcessId,
    string OutputFilePath);

internal sealed record CliTemplateListDto(
    IReadOnlyList<CliTemplateDto> Templates,
    int Count,
    string? DefaultTemplateId);

internal sealed record CliTemplateBuildDto(
    bool Started,
    BuildProgressInfo? Progress,
    CliTemplateDto? Template = null);

internal sealed record CliTemplateActionDto(
    string TemplateId,
    string Action,
    CliTemplateDto? Template = null,
    CliRunningSandboxDto? MaintenanceSession = null,
    bool? Attached = null);

internal sealed record CliImageListDto(
    IReadOnlyList<CliBaseImageDto> BaseImages,
    int Count);

internal sealed record CliIsoInspectDto(
    string IsoPath,
    IReadOnlyList<IsoEditionInfo> Editions,
    int Count);

internal sealed record CliImageBuildDto(
    bool Started,
    BuildProgressInfo? Progress,
    CliBaseImageDto? BaseImage = null);

internal sealed record CliImageActionDto(
    string BaseImageId,
    string Action);

internal sealed record CliHostDoctorDto(
    string CliVersion,
    string? ServiceVersion,
    string ServiceState,
    bool ServiceReachable,
    bool HasAdminAccess,
    bool IsHostEnvironmentReady,
    bool IsHostOsSupported,
    bool IsHostRebootPending,
    bool IsHostRemediationInProgress,
    WarmStandbyStatus? StandbyStatus,
    int GpuCount,
    HostPrerequisiteReport? Prerequisites);

internal sealed record CliHostGpusDto(
    IReadOnlyList<HostGpuDeviceInfo> Gpus,
    int Count);

internal sealed record CliHostRemediateDto(
    bool Started,
    HostRemediationProgress? Progress,
    HostPrerequisiteReport? Prerequisites);

internal sealed record CliHostRestartDto(
    bool RestartRequested,
    bool IsHostRebootPending);

internal sealed record CliSettingEntryDto(
    string Key,
    string Value,
    string Scope,
    bool Writable);

internal sealed record CliSettingsListDto(
    IReadOnlyList<CliSettingEntryDto> Settings,
    int Count);

internal sealed record CliSettingUpdateDto(
    string Key,
    string Value,
    string Scope);

internal sealed record CliActivityListDto(
    IReadOnlyList<ActivityLogEntry> Entries,
    int Count,
    bool HasMore = false,
    long? NextBeforeId = null,
    long? NextBeforeTimestampUtcMs = null);

internal sealed record CliActivityClearDto(
    bool Cleared,
    int RemainingCount);

internal sealed record CliDiagnosticsExportDto(
    string Path,
    string Mode,
    string? FallbackReason = null);

internal sealed record CliUpdateStatusDto(
    string CurrentVersion,
    UpdateChannel Channel,
    bool IsSupportedInstall,
    bool AutoCheckEnabled,
    bool AutoDownloadEnabled,
    DateTimeOffset? LastCheckedUtc,
    string? StagedVersion,
    string? StagedInstallerPath,
    bool StagedReady);

internal sealed record CliUpdateCheckDto(
    string CurrentVersion,
    UpdateChannel Channel,
    string Status,
    string? LatestVersion,
    bool IsPrerelease,
    int? MinWindowsBuild,
    int CurrentWindowsBuild,
    bool BlockedByMinWindowsBuild,
    int? MinimumSupportedBaseImageFormatVersion,
    int? MinimumSupportedTemplateEnvironmentVersion,
    long? AssetSizeBytes,
    string? AssetFileName,
    string? AssetSha256,
    DateTimeOffset? PublishedAtUtc);

internal sealed record CliMenuStatusDto(
    bool SupportedOnCurrentOs,
    bool CanRegisterInInstallDir,
    bool IsInstalled,
    string InstallDirectory);

internal sealed record CliMenuActionDto(
    string Action,
    bool AllUsers,
    bool Skipped,
    string Message);

internal sealed record CliSimpleActionDto(
    string Action,
    string? TargetId = null,
    string? Message = null);

internal sealed record CliSkillInfoDto(
    string Name,
    string Version,
    string Description,
    string License,
    string Compatibility,
    IReadOnlyList<string> References);

internal sealed record CliSkillListDto(
    IReadOnlyList<CliSkillInfoDto> Skills,
    int Count);

internal sealed record CliSkillShowDto(
    string Name,
    string Version,
    string File,
    string Content,
    IReadOnlyList<string> References);

internal sealed record CliSkillHarnessStatusDto(
    string HarnessId,
    string DisplayName,
    string Scope,
    string TargetDirectory,
    bool HarnessDetected,
    string Status,
    string? InstalledVersion,
    string CurrentCliVersion,
    IReadOnlyList<string>? SharedWithHarnesses = null);

internal sealed record CliSkillStatusDto(
    string SkillName,
    string CurrentCliVersion,
    IReadOnlyList<CliSkillHarnessStatusDto> Targets,
    int Count);

internal sealed record CliSkillOperationItemDto(
    string Action,
    string TargetDirectory,
    IReadOnlyList<string> Harnesses,
    string Scope,
    bool DryRun,
    IReadOnlyList<string> Files);

internal sealed record CliSkillOperationDto(
    string Operation,
    string SkillName,
    string CliVersion,
    bool DryRun,
    IReadOnlyList<CliSkillOperationItemDto> Results,
    int Count);

internal sealed record CliExecResultDto(
    string SandboxId,
    string SandboxName,
    bool SandboxStarted,
    bool? SandboxKept,
    string ExecutionId,
    string Status,
    int GuestPid,
    int? ExitCode,
    bool TimedOut,
    bool Canceled,
    DateTimeOffset StartedAtUtc,
    DateTimeOffset? CompletedAtUtc,
    long DurationMs,
    string WorkingDirectory,
    string UserContext,
    string OutputEncoding,
    string? Stdout,
    string? Stderr,
    long StdoutBytes,
    long StderrBytes,
    bool StdoutTruncated,
    bool StderrTruncated);

internal sealed record CliExecJobSummaryDto(
    string ExecutionId,
    int GuestPid,
    string Status,
    int? ExitCode,
    long DurationMs,
    string UserContext,
    string WorkingDirectory,
    string Command,
    DateTimeOffset StartedAtUtc,
    DateTimeOffset? CompletedAtUtc);

internal sealed record CliExecJobListDto(
    string SandboxId,
    string SandboxName,
    IReadOnlyList<CliExecJobSummaryDto> Jobs,
    int Count);

internal sealed record CliExecJobActionDto(
    string SandboxId,
    string SandboxName,
    string ExecutionId,
    string Action,
    bool Killed,
    string Status);

internal sealed record CliCopyResultDto(
    string SandboxId,
    string SandboxName,
    string Direction,
    string SourcePath,
    string DestinationPath,
    bool IsDirectory,
    int FilesCopied,
    int DirectoriesCreated,
    long BytesTransferred,
    int SkippedReparsePoints,
    string? Sha256,
    long DurationMs,
    bool SandboxStarted = false);
