using Sandvisor.Core.Models;

namespace Sandvisor.Core.Diagnostics;

public enum PrerequisiteCheckId
{
    WindowsVersion = 0,
    HardwareVirtualization = 1,
    VirtualMachinePlatform = 2,
    VirtualNetworking = 3,
    WindowsComponents = 4,
    InstallDriveSpace = 5,
    SandboxStorageSpace = 6,
    NatAndFirewall = 7,
    SystemMemory = 8,
    GpuAcceleration = 9,
}

public enum PrerequisiteStatus
{
    Passed = 0,
    Warning = 1,
    Failed = 2,
}

public enum PrerequisiteSeverity
{
    InstallBlocker = 0,
    RuntimeRequired = 1,
    Recommended = 2,
}

public enum PrerequisiteRemediationKind
{
    None = 0,
    AutoEnable = 1,
    RebootPending = 2,
    ManualBios = 3,
    UnsupportedHardwareOrOs = 4,
    ManualRepair = 5,
}

[Flags]
public enum HostRemediationActions
{
    None = 0,
    EnableVirtualMachinePlatform = 1 << 0,
    EnableHypervisorAutoLaunch = 1 << 1,
    EnableVmComputeService = 1 << 2,
    EnableHnsService = 1 << 3,
    EnableBfeService = 1 << 4,
    EnableSharedAccessService = 1 << 5,
}

public enum PrerequisiteReason
{
    Passed = 0,
    WindowsUnsupportedArchitecture = 1,
    WindowsBuildTooOld = 2,
    VirtualizationUnsupportedArchitecture = 3,
    VirtualizationDriverNotRunning = 4,
    HypervisorNotRunning = 5,
    NestedVirtualizationUnavailable = 6,
    BiosVirtualizationDisabled = 7,
    SlatNotSupported = 8,
    VirtualMachinePlatformMissing = 9,
    VmComputeDisabled = 10,
    HvSocketControlNotRunning = 11,
    VirtualNetworkingMissing = 12,
    HnsDisabled = 13,
    WindowsComponentsMissing = 14,
    InstallDriveUnavailable = 15,
    InstallDriveLowSpace = 16,
    SandboxStorageUnavailable = 17,
    SandboxStorageLowSpace = 18,
    NatFirewallBfeDisabled = 19,
    NatFirewallSharedAccessDisabled = 20,
    NatFirewallComponentsMissing = 21,
    SystemMemoryUnknown = 22,
    SystemMemoryLow = 23,
    GpuAccelerationUnavailable = 24,
    VirtualMachinePlatformRebootPending = 25,
}

public sealed record HostPrerequisiteItem(
    PrerequisiteCheckId Id,
    PrerequisiteStatus Status,
    PrerequisiteSeverity Severity,
    PrerequisiteReason Reason,
    PrerequisiteRemediationKind RemediationKind,
    HostRemediationActions SuggestedActions,
    string Title,
    string Detail,
    string? RemediationCommand = null,
    int OsBuildNumber = 0,
    string? DetectedArchitecture = null,
    string? OsEditionKey = null,
    string? OsDisplayName = null,
    ulong MeasuredBytes = 0,
    string? DriveLabel = null,
    int DeviceCount = 0,
    string? MissingComponents = null);

public sealed record HostPrerequisiteReport(
    IReadOnlyList<HostPrerequisiteItem> Items,
    bool CanInstallSilent,
    bool CanInstallGui,
    bool IsOsSupported,
    bool IsRuntimeReady,
    bool HasRuntimeRequiredIssues,
    bool HasWarnings,
    bool IsRebootPending,
    HostRemediationActions AggregatedRemediationActions,
    bool CanAutoRemediate,
    bool RequiresManualBiosAction,
    int FailedInstallBlockerCount,
    int FailedRuntimeRequiredCount,
    int WarningCount,
    int OsBuildNumber = 0,
    string? OsEditionKey = null,
    string? OsDisplayName = null);

public sealed record HostRemediationProgress(
    string OperationId,
    bool IsRunning,
    bool IsCompleted,
    bool Succeeded,
    bool RequiresReboot,
    bool RecoveredWithoutReboot,
    int PercentComplete,
    string Stage,
    string? StageKey = null,
    IReadOnlyList<string>? StageArgs = null,
    IReadOnlyList<BuildStepProgress>? CompletedSteps = null,
    string? ErrorMessage = null,
    string? ErrorCode = null,
    HostPrerequisiteReport? UpdatedReport = null);

public sealed record HostRebootPendingMarker(
    long BootEpochUnixSeconds,
    long RecordedTickCount64,
    DateTimeOffset RecordedAtUtc,
    string Reason);
