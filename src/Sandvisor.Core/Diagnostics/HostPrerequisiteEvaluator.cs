using System.Globalization;
using System.Runtime.InteropServices;
using System.Runtime.Intrinsics.X86;
using System.Text.Json;
using Microsoft.Win32;
using Sandvisor.Core.Interop;
using Sandvisor.Core.Models;

namespace Sandvisor.Core.Diagnostics;

/// <summary>
/// Read-only host probe interface enabling deterministic integration testing of
/// <see cref="HostPrerequisiteEvaluator"/> across Windows editions, hardware states,
/// and boot-session reboot markers without mutating host registry or OS state.
/// </summary>
public interface IHostPrerequisiteProbe
{
    bool IsWindows { get; }

    bool Is64BitOperatingSystem { get; }

    Architecture OsArchitecture { get; }

    Version OsVersion { get; }

    bool IsX86BaseSupported { get; }

    (string? EditionId, string? ProductName) ReadWindowsEditionInfo();

    (int Eax, int Ebx, int Ecx, int Edx) CpuId(int functionId, int subFunctionId);

    bool IsProcessorFeaturePresent(uint processorFeature);

    bool TryQueryServiceStatus(string serviceName, out uint currentState);

    bool TryQueryServiceStartType(string serviceName, out uint startType);

    bool TryProbeSystemLibrary(string dllFileName);

    bool SystemFileExists(string fileName);

    bool TryGetDiskFreeSpace(string targetPath, out ulong freeBytes, out string driveLabel);

    bool TryGetTotalPhysicalMemoryBytes(out ulong totalBytes);

    int CountPartitionableGpuInterfaces();

    bool IsVirtualMachinePlatformEnablePending();

    long GetTickCount64();

    DateTimeOffset GetUtcNow();
}

/// <summary>
/// Shared host prerequisite evaluator used by <c>Sandvisor.Setup</c>, <c>Sandvisor.Service</c>,
/// and <c>Sandvisor.App</c>. Separates hard install blockers from runtime virtualization requirements
/// so Sandvisor installs cleanly on Windows 11 (including Home editions) and guides users through
/// in-app Virtual Machine Platform activation.
/// </summary>
public static partial class HostPrerequisiteEvaluator
{
    public const int Windows11MinBuild = 22000;
    public const ulong MinInstallFreeSpaceBytes = 500UL * 1024 * 1024;
    public const ulong RecommendedDataFreeSpaceBytes = 20UL * 1024 * 1024 * 1024;
    public const ulong RecommendedMinPhysicalMemoryBytes = 15UL * 512 * 1024 * 1024; // 7.5 GiB
    public const string RebootPendingMarkerFileName = "host-reboot-pending.json";

    public const HostRemediationActions AllValidRemediationActions =
        HostRemediationActions.EnableVirtualMachinePlatform
        | HostRemediationActions.EnableHypervisorAutoLaunch
        | HostRemediationActions.EnableVmComputeService
        | HostRemediationActions.EnableHnsService
        | HostRemediationActions.EnableBfeService
        | HostRemediationActions.EnableSharedAccessService;

    private const uint PfSecondLevelAddressTranslation = 20u;
    private const uint PfVirtFirmwareEnabled = 21u;

    private const uint HypervisorPresentBit = 0x8000_0000u;
    private const uint MinHypervisorLeaf = 0x4000_0003u;
    private const int MicrosoftHvEbx = 0x7263694D; // "Micr"
    private const int MicrosoftHvEcx = 0x666F736F; // "osof"
    private const int MicrosoftHvEdx = 0x76482074; // "t Hv"
    private const int MicrosoftHvInterfaceId = 0x31237648; // "Hv#1"
    private const int CreatePartitionsFlag = 1;

    private const string VidDriverServiceName = "vid";
    private const string VmComputeServiceName = "vmcompute";
    private const string HvSocketControlServiceName = "hvsocketcontrol";
    private const string HnsServiceName = "hns";
    private const string SharedAccessServiceName = "SharedAccess";
    private const string BfeServiceName = "BFE";

    private const string EnableVirtualMachinePlatformCommand =
        "dism /online /enable-feature /featurename:VirtualMachinePlatform /all";
    private const string EnableHypervisorLaunchCommand = "bcdedit /set hypervisorlaunchtype auto";
    private const string EnableVmComputeCommand = "sc config vmcompute start= demand";
    private const string EnableHnsCommand = "sc config hns start= demand";
    private const string EnableSharedAccessCommand = "sc config SharedAccess start= demand";
    private const string EnableBfeCommand = "sc config BFE start= auto";
    private const string SystemFileCheckCommand = "sfc /scannow";

    private const long BootEpochDriftToleranceSeconds = 30;
    private const int CbsStateInstallPending = 0x60;
    private const int CbsStateStagePending = 0x68;
    private const int CbsStateUninstallPending = 0x05;
    private const int CbsStateSuperseded = 0x50;

    public static HostPrerequisiteItem CheckWindowsVersion(IHostPrerequisiteProbe? probe = null)
    {
        if (probe is not null)
        {
            return CheckWindowsVersionCore(probe);
        }

        using var liveProbe = new WindowsHostPrerequisiteProbe(openScm: false);
        return CheckWindowsVersionCore(liveProbe);
    }

    public static HostPrerequisiteReport Evaluate(
        string? dataRootPath = null,
        string? installDirectory = null,
        bool includeInstallDriveCheck = false,
        IHostPrerequisiteProbe? probe = null)
    {
        if (probe is not null)
        {
            return EvaluateCore(probe, dataRootPath, installDirectory, includeInstallDriveCheck);
        }

        using var liveProbe = new WindowsHostPrerequisiteProbe(openScm: true);
        return EvaluateCore(liveProbe, dataRootPath, installDirectory, includeInstallDriveCheck);
    }

    public static string GetRebootPendingMarkerPath(string dataRootPath)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(dataRootPath);
        return Path.Combine(dataRootPath, RebootPendingMarkerFileName);
    }

    public static long ComputeBootEpochUnixSeconds(long tickCount64, DateTimeOffset utcNow)
    {
        long uptimeSeconds = Math.Max(0L, tickCount64 / 1000L);
        return utcNow.ToUnixTimeSeconds() - uptimeSeconds;
    }

    public static bool IsMarkerActiveForBootSession(
        HostRebootPendingMarker marker,
        long currentTickCount64,
        DateTimeOffset currentUtcNow)
    {
        ArgumentNullException.ThrowIfNull(marker);

        if (marker.BootEpochUnixSeconds <= 0 || currentTickCount64 < marker.RecordedTickCount64)
        {
            return false;
        }

        long currentBootEpoch = ComputeBootEpochUnixSeconds(currentTickCount64, currentUtcNow);
        return Math.Abs(currentBootEpoch - marker.BootEpochUnixSeconds) <= BootEpochDriftToleranceSeconds;
    }

    public static void WriteRebootPendingMarker(
        string dataRootPath,
        string reason,
        IHostPrerequisiteProbe? probe = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(dataRootPath);
        Directory.CreateDirectory(dataRootPath);

        long tickCount = probe?.GetTickCount64() ?? GetTickCount64Native();
        DateTimeOffset now = probe?.GetUtcNow() ?? DateTimeOffset.UtcNow;
        var marker = new HostRebootPendingMarker(
            BootEpochUnixSeconds: ComputeBootEpochUnixSeconds(tickCount, now),
            RecordedTickCount64: tickCount,
            RecordedAtUtc: now,
            Reason: string.IsNullOrWhiteSpace(reason) ? "HostRemediation" : reason);

        string markerPath = GetRebootPendingMarkerPath(dataRootPath);
        string tempPath = $"{markerPath}.{Guid.NewGuid():N}.tmp";
        string json = JsonSerializer.Serialize(marker, SandvisorIpcJsonContext.Default.HostRebootPendingMarker);
        File.WriteAllText(tempPath, json);
        File.Move(tempPath, markerPath, overwrite: true);
    }

    public static bool HasActiveRebootPendingMarker(
        string? dataRootPath,
        IHostPrerequisiteProbe? probe = null,
        bool deleteIfExpired = false)
    {
        if (string.IsNullOrWhiteSpace(dataRootPath))
        {
            return false;
        }

        string markerPath = GetRebootPendingMarkerPath(dataRootPath);
        if (!File.Exists(markerPath))
        {
            return false;
        }

        try
        {
            if ((File.GetAttributes(markerPath) & FileAttributes.ReparsePoint) != 0)
            {
                return false;
            }

            string json = File.ReadAllText(markerPath);
            HostRebootPendingMarker? marker = JsonSerializer.Deserialize(
                json,
                SandvisorIpcJsonContext.Default.HostRebootPendingMarker);
            if (marker is null)
            {
                return false;
            }

            long currentTick = probe?.GetTickCount64() ?? GetTickCount64Native();
            DateTimeOffset currentUtcNow = probe?.GetUtcNow() ?? DateTimeOffset.UtcNow;
            if (IsMarkerActiveForBootSession(marker, currentTick, currentUtcNow))
            {
                return true;
            }

            if (deleteIfExpired)
            {
                TryDeleteMarkerFile(markerPath);
            }

            return false;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException)
        {
            return false;
        }
    }

    public static void ClearRebootPendingMarkerBestEffort(string? dataRootPath)
    {
        if (string.IsNullOrWhiteSpace(dataRootPath))
        {
            return;
        }

        TryDeleteMarkerFile(GetRebootPendingMarkerPath(dataRootPath));
    }

    public static string NormalizeEditionKey(string? editionId, string? productName, int buildNumber)
    {
        if (!string.IsNullOrWhiteSpace(editionId))
        {
            string trimmed = editionId.Trim();
            switch (trimmed.ToUpperInvariant())
            {
                case "CORE":
                case "CORESINGLELANGUAGE":
                case "CORECOUNTRYSPECIFIC":
                case "COREN":
                    return "Home";
                case "PROFESSIONAL":
                case "PROFESSIONALN":
                    return "Pro";
                case "PROFESSIONALWORKSTATION":
                case "PROFESSIONALWORKSTATIONN":
                    return "ProWorkstation";
                case "PROFESSIONALEDUCATION":
                case "PROFESSIONALEDUCATIONN":
                    return "ProEducation";
                case "ENTERPRISE":
                case "ENTERPRISEN":
                case "ENTERPRISES":
                case "ENTERPRISESN":
                    return "Enterprise";
                case "IOTENTERPRISE":
                case "IOTENTERPRISES":
                case "IOTENTERPRISEK":
                case "IOTENTERPRISESK":
                    return "IoTEnterprise";
                case "EDUCATION":
                case "EDUCATIONN":
                    return "Education";
            }
        }

        if (!string.IsNullOrWhiteSpace(productName))
        {
            string normalizedProduct = NormalizeProductName(productName, buildNumber);
            if (normalizedProduct.Contains("Home", StringComparison.OrdinalIgnoreCase))
            {
                return "Home";
            }

            if (normalizedProduct.Contains("Pro for Workstations", StringComparison.OrdinalIgnoreCase))
            {
                return "ProWorkstation";
            }

            if (normalizedProduct.Contains("Pro Education", StringComparison.OrdinalIgnoreCase))
            {
                return "ProEducation";
            }

            if (normalizedProduct.Contains("IoT Enterprise", StringComparison.OrdinalIgnoreCase))
            {
                return "IoTEnterprise";
            }

            if (normalizedProduct.Contains("Enterprise", StringComparison.OrdinalIgnoreCase))
            {
                return "Enterprise";
            }

            if (normalizedProduct.Contains("Education", StringComparison.OrdinalIgnoreCase))
            {
                return "Education";
            }

            if (normalizedProduct.Contains("Pro", StringComparison.OrdinalIgnoreCase))
            {
                return "Pro";
            }
        }

        return string.IsNullOrWhiteSpace(editionId) ? "Unknown" : editionId.Trim();
    }

    public static string NormalizeProductName(string? productName, int buildNumber)
    {
        if (string.IsNullOrWhiteSpace(productName))
        {
            return buildNumber >= Windows11MinBuild ? "Windows 11" : "Windows 10";
        }

        string trimmed = productName.Trim();
        if (buildNumber >= Windows11MinBuild
            && trimmed.StartsWith("Windows 10", StringComparison.OrdinalIgnoreCase))
        {
            return "Windows 11" + trimmed["Windows 10".Length..];
        }

        return trimmed;
    }

    public static string FormatBytes(ulong bytes)
    {
        const double OneMegabyte = 1024.0 * 1024.0;
        const double OneGigabyte = 1024.0 * 1024.0 * 1024.0;

        if (bytes < (ulong)OneGigabyte)
        {
            double megabytes = bytes / OneMegabyte;
            return string.Create(CultureInfo.InvariantCulture, $"{megabytes:0} MB");
        }

        double gigabytes = bytes / OneGigabyte;
        return string.Create(CultureInfo.InvariantCulture, $"{gigabytes:0.0} GB");
    }

    private static HostPrerequisiteReport EvaluateCore(
        IHostPrerequisiteProbe probe,
        string? dataRootPath,
        string? installDirectory,
        bool includeInstallDriveCheck)
    {
        bool vmpCbsPending = probe.IsVirtualMachinePlatformEnablePending();
        bool markerPending = HasActiveRebootPendingMarker(dataRootPath, probe);
        bool isRebootPending = vmpCbsPending || markerPending;

        var items = new List<HostPrerequisiteItem>(10);

        HostPrerequisiteItem windowsCheck = CheckWindowsVersionCore(probe);
        items.Add(windowsCheck);
        items.Add(CheckHardwareVirtualization(probe, isRebootPending));
        items.Add(CheckVirtualMachinePlatform(probe, isRebootPending));
        items.Add(CheckVirtualNetworking(probe, isRebootPending));
        items.Add(CheckWindowsComponents(probe));

        if (includeInstallDriveCheck || !string.IsNullOrWhiteSpace(installDirectory))
        {
            items.Add(CheckInstallDriveSpace(probe, installDirectory));
        }

        items.Add(CheckSandboxStorageSpace(probe, dataRootPath));
        items.Add(CheckNatAndFirewall(probe));
        items.Add(CheckSystemMemory(probe));
        items.Add(CheckGpuAcceleration(probe));

        int failedInstallBlockerCount = 0;
        int failedRuntimeRequiredCount = 0;
        int warningCount = 0;
        bool hasNonAutoRuntimeBlocker = false;
        bool requiresManualBiosAction = false;
        bool hasAutoEnableRuntimeIssue = false;
        HostRemediationActions aggregatedActions = HostRemediationActions.None;

        for (int i = 0; i < items.Count; i++)
        {
            HostPrerequisiteItem item = items[i];
            if (item.Status == PrerequisiteStatus.Passed)
            {
                continue;
            }

            if (item.SuggestedActions != HostRemediationActions.None)
            {
                aggregatedActions |= item.SuggestedActions;
            }

            switch (item.Severity)
            {
                case PrerequisiteSeverity.InstallBlocker:
                    failedInstallBlockerCount++;
                    break;
                case PrerequisiteSeverity.RuntimeRequired:
                    failedRuntimeRequiredCount++;
                    if (item.RemediationKind == PrerequisiteRemediationKind.ManualBios)
                    {
                        requiresManualBiosAction = true;
                        hasNonAutoRuntimeBlocker = true;
                    }
                    else if (item.RemediationKind is PrerequisiteRemediationKind.UnsupportedHardwareOrOs
                        or PrerequisiteRemediationKind.ManualRepair)
                    {
                        hasNonAutoRuntimeBlocker = true;
                    }
                    else if (item.RemediationKind == PrerequisiteRemediationKind.AutoEnable)
                    {
                        hasAutoEnableRuntimeIssue = true;
                    }

                    break;
                case PrerequisiteSeverity.Recommended:
                    warningCount++;
                    break;
            }
        }

        bool isOsSupported = windowsCheck.Status == PrerequisiteStatus.Passed;
        bool canInstallSilent = failedInstallBlockerCount == 0;
        bool canInstallGui = canInstallSilent && isOsSupported;
        bool isRuntimeReady = failedInstallBlockerCount == 0 && failedRuntimeRequiredCount == 0;

        // If runtime is already completely ready, any stale reboot-pending marker is no longer relevant.
        bool effectiveRebootPending = !isRuntimeReady && isRebootPending;

        bool canAutoRemediate = !isRuntimeReady
            && !effectiveRebootPending
            && !hasNonAutoRuntimeBlocker
            && hasAutoEnableRuntimeIssue
            && aggregatedActions != HostRemediationActions.None;

        return new HostPrerequisiteReport(
            Items: items,
            CanInstallSilent: canInstallSilent,
            CanInstallGui: canInstallGui,
            IsOsSupported: isOsSupported,
            IsRuntimeReady: isRuntimeReady,
            HasRuntimeRequiredIssues: failedRuntimeRequiredCount > 0,
            HasWarnings: warningCount > 0,
            IsRebootPending: effectiveRebootPending,
            AggregatedRemediationActions: aggregatedActions,
            CanAutoRemediate: canAutoRemediate,
            RequiresManualBiosAction: requiresManualBiosAction,
            FailedInstallBlockerCount: failedInstallBlockerCount,
            FailedRuntimeRequiredCount: failedRuntimeRequiredCount,
            WarningCount: warningCount,
            OsBuildNumber: windowsCheck.OsBuildNumber,
            OsEditionKey: windowsCheck.OsEditionKey,
            OsDisplayName: windowsCheck.OsDisplayName);
    }

    private static HostPrerequisiteItem CheckWindowsVersionCore(IHostPrerequisiteProbe probe)
    {
        const string Title = "Windows 11 (64-bit)";
        Version osVersion = probe.OsVersion;
        int buildNumber = osVersion.Build;
        bool isWindows = probe.IsWindows;
        Architecture architecture = probe.OsArchitecture;
        bool isX64 = probe.Is64BitOperatingSystem && architecture == Architecture.X64;

        (string? rawEditionId, string? rawProductName) = probe.ReadWindowsEditionInfo();
        string editionKey = NormalizeEditionKey(rawEditionId, rawProductName, buildNumber);
        string displayName = NormalizeProductName(rawProductName, buildNumber);

        if (!isWindows || !isX64)
        {
            string detectedArch = architecture.ToString().ToUpperInvariant();
            return new HostPrerequisiteItem(
                Id: PrerequisiteCheckId.WindowsVersion,
                Status: PrerequisiteStatus.Failed,
                Severity: PrerequisiteSeverity.InstallBlocker,
                Reason: PrerequisiteReason.WindowsUnsupportedArchitecture,
                RemediationKind: PrerequisiteRemediationKind.UnsupportedHardwareOrOs,
                SuggestedActions: HostRemediationActions.None,
                Title: Title,
                Detail: $"64-bit x64 Windows 11 is required (detected {detectedArch}).",
                OsBuildNumber: buildNumber,
                DetectedArchitecture: detectedArch,
                OsEditionKey: editionKey,
                OsDisplayName: displayName);
        }

        if (osVersion.Major < 10 || buildNumber < Windows11MinBuild)
        {
            return new HostPrerequisiteItem(
                Id: PrerequisiteCheckId.WindowsVersion,
                Status: PrerequisiteStatus.Failed,
                Severity: PrerequisiteSeverity.RuntimeRequired,
                Reason: PrerequisiteReason.WindowsBuildTooOld,
                RemediationKind: PrerequisiteRemediationKind.UnsupportedHardwareOrOs,
                SuggestedActions: HostRemediationActions.None,
                Title: Title,
                Detail: $"Windows 11 Build {Windows11MinBuild} or newer is required (detected Build {buildNumber}).",
                OsBuildNumber: buildNumber,
                DetectedArchitecture: "X64",
                OsEditionKey: editionKey,
                OsDisplayName: displayName);
        }

        string editionSuffix = string.Equals(editionKey, "Unknown", StringComparison.OrdinalIgnoreCase)
            ? string.Empty
            : $" {FormatEnglishEditionLabel(editionKey)}";

        return new HostPrerequisiteItem(
            Id: PrerequisiteCheckId.WindowsVersion,
            Status: PrerequisiteStatus.Passed,
            Severity: PrerequisiteSeverity.RuntimeRequired,
            Reason: PrerequisiteReason.Passed,
            RemediationKind: PrerequisiteRemediationKind.None,
            SuggestedActions: HostRemediationActions.None,
            Title: Title,
            Detail: $"Windows 11{editionSuffix} x64 (Build {buildNumber}).",
            OsBuildNumber: buildNumber,
            DetectedArchitecture: "X64",
            OsEditionKey: editionKey,
            OsDisplayName: displayName);
    }

    private static HostPrerequisiteItem CheckHardwareVirtualization(
        IHostPrerequisiteProbe probe,
        bool isRebootPending)
    {
        const string Title = "Hardware virtualization";

        if (!probe.IsX86BaseSupported)
        {
            return new HostPrerequisiteItem(
                Id: PrerequisiteCheckId.HardwareVirtualization,
                Status: PrerequisiteStatus.Failed,
                Severity: PrerequisiteSeverity.InstallBlocker,
                Reason: PrerequisiteReason.VirtualizationUnsupportedArchitecture,
                RemediationKind: PrerequisiteRemediationKind.UnsupportedHardwareOrOs,
                SuggestedActions: HostRemediationActions.None,
                Title: Title,
                Detail: "An x64 processor with hardware virtualization is required.");
        }

        (int _, int _, int leaf1Ecx, int _) = probe.CpuId(0x00000001, 0);
        bool hypervisorPresent = ((uint)leaf1Ecx & HypervisorPresentBit) != 0;

        bool isRootHypervisorActive = false;
        if (hypervisorPresent)
        {
            (int maxLeaf, int vendorEbx, int vendorEcx, int vendorEdx) = probe.CpuId(unchecked((int)0x40000000), 0);
            bool isMicrosoftHv = (uint)maxLeaf >= MinHypervisorLeaf
                && vendorEbx == MicrosoftHvEbx
                && vendorEcx == MicrosoftHvEcx
                && vendorEdx == MicrosoftHvEdx;

            if (isMicrosoftHv)
            {
                (int interfaceEax, int _, int _, int _) = probe.CpuId(unchecked((int)0x40000001), 0);
                if (interfaceEax == MicrosoftHvInterfaceId)
                {
                    (int _, int privilegeEbx, int _, int _) = probe.CpuId(unchecked((int)0x40000003), 0);
                    isRootHypervisorActive = (privilegeEbx & CreatePartitionsFlag) != 0;
                }
            }
        }

        if (isRootHypervisorActive)
        {
            bool vidRunning = probe.TryQueryServiceStatus(VidDriverServiceName, out uint vidState)
                && vidState == Advapi32ServiceConfig.ServiceRunning;

            if (vidRunning)
            {
                return new HostPrerequisiteItem(
                    Id: PrerequisiteCheckId.HardwareVirtualization,
                    Status: PrerequisiteStatus.Passed,
                    Severity: PrerequisiteSeverity.RuntimeRequired,
                    Reason: PrerequisiteReason.Passed,
                    RemediationKind: PrerequisiteRemediationKind.None,
                    SuggestedActions: HostRemediationActions.None,
                    Title: Title,
                    Detail: "Hardware virtualization and the Windows hypervisor are active.");
            }

            if (isRebootPending)
            {
                return new HostPrerequisiteItem(
                    Id: PrerequisiteCheckId.HardwareVirtualization,
                    Status: PrerequisiteStatus.Failed,
                    Severity: PrerequisiteSeverity.RuntimeRequired,
                    Reason: PrerequisiteReason.VirtualMachinePlatformRebootPending,
                    RemediationKind: PrerequisiteRemediationKind.RebootPending,
                    SuggestedActions: HostRemediationActions.None,
                    Title: Title,
                    Detail: "Virtual Machine Platform is enabled and waiting for a computer restart.");
            }

            return new HostPrerequisiteItem(
                Id: PrerequisiteCheckId.HardwareVirtualization,
                Status: PrerequisiteStatus.Failed,
                Severity: PrerequisiteSeverity.RuntimeRequired,
                Reason: PrerequisiteReason.VirtualizationDriverNotRunning,
                RemediationKind: PrerequisiteRemediationKind.AutoEnable,
                SuggestedActions: HostRemediationActions.EnableVirtualMachinePlatform,
                Title: Title,
                Detail: "The Windows virtualization driver is not running. Enable Virtual Machine Platform and restart your PC.",
                RemediationCommand: EnableVirtualMachinePlatformCommand);
        }

        // Only query IsProcessorFeaturePresent when the root hypervisor is inactive, because
        // Windows VBS / Memory Integrity masks VMX/SVM bits when the hypervisor is running.
        bool virtFirmwareEnabled = probe.IsProcessorFeaturePresent(PfVirtFirmwareEnabled);
        bool slatSupported = probe.IsProcessorFeaturePresent(PfSecondLevelAddressTranslation);

        if (virtFirmwareEnabled && slatSupported)
        {
            if (isRebootPending)
            {
                return new HostPrerequisiteItem(
                    Id: PrerequisiteCheckId.HardwareVirtualization,
                    Status: PrerequisiteStatus.Failed,
                    Severity: PrerequisiteSeverity.RuntimeRequired,
                    Reason: PrerequisiteReason.VirtualMachinePlatformRebootPending,
                    RemediationKind: PrerequisiteRemediationKind.RebootPending,
                    SuggestedActions: HostRemediationActions.None,
                    Title: Title,
                    Detail: "Windows hypervisor configuration is pending a computer restart.");
            }

            return new HostPrerequisiteItem(
                Id: PrerequisiteCheckId.HardwareVirtualization,
                Status: PrerequisiteStatus.Failed,
                Severity: PrerequisiteSeverity.RuntimeRequired,
                Reason: PrerequisiteReason.HypervisorNotRunning,
                RemediationKind: PrerequisiteRemediationKind.AutoEnable,
                SuggestedActions: HostRemediationActions.EnableHypervisorAutoLaunch,
                Title: Title,
                Detail: "Hardware virtualization is enabled, but the Windows hypervisor is not running. Enable hypervisor auto-launch and restart your PC.",
                RemediationCommand: EnableHypervisorLaunchCommand);
        }

        if (!virtFirmwareEnabled && hypervisorPresent)
        {
            return new HostPrerequisiteItem(
                Id: PrerequisiteCheckId.HardwareVirtualization,
                Status: PrerequisiteStatus.Failed,
                Severity: PrerequisiteSeverity.RuntimeRequired,
                Reason: PrerequisiteReason.NestedVirtualizationUnavailable,
                RemediationKind: PrerequisiteRemediationKind.ManualBios,
                SuggestedActions: HostRemediationActions.None,
                Title: Title,
                Detail: "Running inside a virtual machine without nested virtualization. Enable nested virtualization on the host or install on a physical PC.");
        }

        if (!virtFirmwareEnabled)
        {
            return new HostPrerequisiteItem(
                Id: PrerequisiteCheckId.HardwareVirtualization,
                Status: PrerequisiteStatus.Failed,
                Severity: PrerequisiteSeverity.RuntimeRequired,
                Reason: PrerequisiteReason.BiosVirtualizationDisabled,
                RemediationKind: PrerequisiteRemediationKind.ManualBios,
                SuggestedActions: HostRemediationActions.None,
                Title: Title,
                Detail: "Hardware virtualization (Intel VT-x or AMD-V) is disabled in BIOS or UEFI settings. Enable it and restart your PC.");
        }

        return new HostPrerequisiteItem(
            Id: PrerequisiteCheckId.HardwareVirtualization,
            Status: PrerequisiteStatus.Failed,
            Severity: PrerequisiteSeverity.RuntimeRequired,
            Reason: PrerequisiteReason.SlatNotSupported,
            RemediationKind: PrerequisiteRemediationKind.UnsupportedHardwareOrOs,
            SuggestedActions: HostRemediationActions.None,
            Title: Title,
            Detail: "Processor does not support Second Level Address Translation (SLAT), which is required for hardware-isolated sandboxes.");
    }

    private static HostPrerequisiteItem CheckVirtualMachinePlatform(
        IHostPrerequisiteProbe probe,
        bool isRebootPending)
    {
        const string Title = "Virtual Machine Platform";

        bool hasComputeCore = probe.TryProbeSystemLibrary("computecore.dll");
        bool hasVmwp = probe.SystemFileExists("vmwp.exe");
        bool vmComputeExists = probe.TryQueryServiceStartType(VmComputeServiceName, out uint vmComputeStartType);
        bool vmComputeEnabled = vmComputeExists && vmComputeStartType != Advapi32ServiceConfig.ServiceDisabled;
        bool hvSocketRunning = probe.TryQueryServiceStatus(HvSocketControlServiceName, out uint hvSocketState)
            && hvSocketState == Advapi32ServiceConfig.ServiceRunning;

        if (hasComputeCore && hasVmwp && vmComputeEnabled && hvSocketRunning)
        {
            return new HostPrerequisiteItem(
                Id: PrerequisiteCheckId.VirtualMachinePlatform,
                Status: PrerequisiteStatus.Passed,
                Severity: PrerequisiteSeverity.RuntimeRequired,
                Reason: PrerequisiteReason.Passed,
                RemediationKind: PrerequisiteRemediationKind.None,
                SuggestedActions: HostRemediationActions.None,
                Title: Title,
                Detail: "Virtual Machine Platform and host compute services are ready.");
        }

        if (isRebootPending && (!hasComputeCore || !hasVmwp || !vmComputeExists || !hvSocketRunning))
        {
            return new HostPrerequisiteItem(
                Id: PrerequisiteCheckId.VirtualMachinePlatform,
                Status: PrerequisiteStatus.Failed,
                Severity: PrerequisiteSeverity.RuntimeRequired,
                Reason: PrerequisiteReason.VirtualMachinePlatformRebootPending,
                RemediationKind: PrerequisiteRemediationKind.RebootPending,
                SuggestedActions: HostRemediationActions.None,
                Title: Title,
                Detail: "Virtual Machine Platform is enabled and waiting for a computer restart.");
        }

        if (!hasComputeCore || !hasVmwp || !vmComputeExists)
        {
            return new HostPrerequisiteItem(
                Id: PrerequisiteCheckId.VirtualMachinePlatform,
                Status: PrerequisiteStatus.Failed,
                Severity: PrerequisiteSeverity.RuntimeRequired,
                Reason: PrerequisiteReason.VirtualMachinePlatformMissing,
                RemediationKind: PrerequisiteRemediationKind.AutoEnable,
                SuggestedActions: HostRemediationActions.EnableVirtualMachinePlatform,
                Title: Title,
                Detail: "Windows Virtual Machine Platform is not installed. Enable it as administrator and restart your PC.",
                RemediationCommand: EnableVirtualMachinePlatformCommand);
        }

        if (!vmComputeEnabled)
        {
            return new HostPrerequisiteItem(
                Id: PrerequisiteCheckId.VirtualMachinePlatform,
                Status: PrerequisiteStatus.Failed,
                Severity: PrerequisiteSeverity.RuntimeRequired,
                Reason: PrerequisiteReason.VmComputeDisabled,
                RemediationKind: PrerequisiteRemediationKind.AutoEnable,
                SuggestedActions: HostRemediationActions.EnableVmComputeService,
                Title: Title,
                Detail: "The Hyper-V Host Compute Service is disabled. Re-enable it to run sandboxes.",
                RemediationCommand: EnableVmComputeCommand);
        }

        return new HostPrerequisiteItem(
            Id: PrerequisiteCheckId.VirtualMachinePlatform,
            Status: PrerequisiteStatus.Failed,
            Severity: PrerequisiteSeverity.RuntimeRequired,
            Reason: PrerequisiteReason.HvSocketControlNotRunning,
            RemediationKind: PrerequisiteRemediationKind.AutoEnable,
            SuggestedActions: HostRemediationActions.EnableVirtualMachinePlatform,
            Title: Title,
            Detail: "The virtual machine communication driver is not running. Enable Virtual Machine Platform and restart your PC.",
            RemediationCommand: EnableVirtualMachinePlatformCommand);
    }

    private static HostPrerequisiteItem CheckVirtualNetworking(
        IHostPrerequisiteProbe probe,
        bool isRebootPending)
    {
        const string Title = "Virtual networking";

        bool hasComputeNetwork = probe.TryProbeSystemLibrary("computenetwork.dll");
        bool hnsExists = probe.TryQueryServiceStartType(HnsServiceName, out uint hnsStartType);
        bool hnsEnabled = hnsExists && hnsStartType != Advapi32ServiceConfig.ServiceDisabled;

        if (hasComputeNetwork && hnsEnabled)
        {
            return new HostPrerequisiteItem(
                Id: PrerequisiteCheckId.VirtualNetworking,
                Status: PrerequisiteStatus.Passed,
                Severity: PrerequisiteSeverity.RuntimeRequired,
                Reason: PrerequisiteReason.Passed,
                RemediationKind: PrerequisiteRemediationKind.None,
                SuggestedActions: HostRemediationActions.None,
                Title: Title,
                Detail: "Host virtual networking service is available.");
        }

        if (isRebootPending && (!hasComputeNetwork || !hnsExists))
        {
            return new HostPrerequisiteItem(
                Id: PrerequisiteCheckId.VirtualNetworking,
                Status: PrerequisiteStatus.Failed,
                Severity: PrerequisiteSeverity.RuntimeRequired,
                Reason: PrerequisiteReason.VirtualMachinePlatformRebootPending,
                RemediationKind: PrerequisiteRemediationKind.RebootPending,
                SuggestedActions: HostRemediationActions.None,
                Title: Title,
                Detail: "Windows virtual networking components will finish activating after restarting your PC.");
        }

        if (!hasComputeNetwork || !hnsExists)
        {
            return new HostPrerequisiteItem(
                Id: PrerequisiteCheckId.VirtualNetworking,
                Status: PrerequisiteStatus.Failed,
                Severity: PrerequisiteSeverity.RuntimeRequired,
                Reason: PrerequisiteReason.VirtualNetworkingMissing,
                RemediationKind: PrerequisiteRemediationKind.AutoEnable,
                SuggestedActions: HostRemediationActions.EnableVirtualMachinePlatform,
                Title: Title,
                Detail: "Windows virtual networking components are missing. Enable Virtual Machine Platform and restart your PC.",
                RemediationCommand: EnableVirtualMachinePlatformCommand);
        }

        return new HostPrerequisiteItem(
            Id: PrerequisiteCheckId.VirtualNetworking,
            Status: PrerequisiteStatus.Failed,
            Severity: PrerequisiteSeverity.RuntimeRequired,
            Reason: PrerequisiteReason.HnsDisabled,
            RemediationKind: PrerequisiteRemediationKind.AutoEnable,
            SuggestedActions: HostRemediationActions.EnableHnsService,
            Title: Title,
            Detail: "The Host Network Service is disabled. Re-enable it to run sandboxes.",
            RemediationCommand: EnableHnsCommand);
    }

    private static HostPrerequisiteItem CheckWindowsComponents(IHostPrerequisiteProbe probe)
    {
        const string Title = "Windows disk and display components";
        var missing = new List<string>(5);

        if (!probe.TryProbeSystemLibrary("virtdisk.dll"))
        {
            missing.Add("virtdisk.dll");
        }

        if (!probe.SystemFileExists("mstscax.dll"))
        {
            missing.Add("mstscax.dll");
        }

        if (!probe.SystemFileExists("dism.exe"))
        {
            missing.Add("dism.exe");
        }

        if (!probe.SystemFileExists("diskpart.exe"))
        {
            missing.Add("diskpart.exe");
        }

        if (!probe.SystemFileExists("bcdedit.exe"))
        {
            missing.Add("bcdedit.exe");
        }

        if (missing.Count == 0)
        {
            return new HostPrerequisiteItem(
                Id: PrerequisiteCheckId.WindowsComponents,
                Status: PrerequisiteStatus.Passed,
                Severity: PrerequisiteSeverity.RuntimeRequired,
                Reason: PrerequisiteReason.Passed,
                RemediationKind: PrerequisiteRemediationKind.None,
                SuggestedActions: HostRemediationActions.None,
                Title: Title,
                Detail: "Required Windows disk and seamless window components are present.");
        }

        string missingList = string.Join(", ", missing);
        return new HostPrerequisiteItem(
            Id: PrerequisiteCheckId.WindowsComponents,
            Status: PrerequisiteStatus.Failed,
            Severity: PrerequisiteSeverity.RuntimeRequired,
            Reason: PrerequisiteReason.WindowsComponentsMissing,
            RemediationKind: PrerequisiteRemediationKind.ManualRepair,
            SuggestedActions: HostRemediationActions.None,
            Title: Title,
            Detail: $"Required Windows system files are missing ({missingList}). Repair Windows system files and try again.",
            RemediationCommand: SystemFileCheckCommand,
            MissingComponents: missingList);
    }

    private static HostPrerequisiteItem CheckInstallDriveSpace(
        IHostPrerequisiteProbe probe,
        string? installDirectory)
    {
        const string Title = "Install drive space";
        string targetPath = string.IsNullOrWhiteSpace(installDirectory)
            ? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "Sandvisor")
            : installDirectory;

        if (!probe.TryGetDiskFreeSpace(targetPath, out ulong freeBytes, out string driveLabel))
        {
            return new HostPrerequisiteItem(
                Id: PrerequisiteCheckId.InstallDriveSpace,
                Status: PrerequisiteStatus.Failed,
                Severity: PrerequisiteSeverity.InstallBlocker,
                Reason: PrerequisiteReason.InstallDriveUnavailable,
                RemediationKind: PrerequisiteRemediationKind.None,
                SuggestedActions: HostRemediationActions.None,
                Title: Title,
                Detail: "The selected install drive could not be accessed. Choose a valid local drive.");
        }

        if (freeBytes < MinInstallFreeSpaceBytes)
        {
            return new HostPrerequisiteItem(
                Id: PrerequisiteCheckId.InstallDriveSpace,
                Status: PrerequisiteStatus.Failed,
                Severity: PrerequisiteSeverity.InstallBlocker,
                Reason: PrerequisiteReason.InstallDriveLowSpace,
                RemediationKind: PrerequisiteRemediationKind.None,
                SuggestedActions: HostRemediationActions.None,
                Title: Title,
                Detail: $"Only {FormatBytes(freeBytes)} free on {driveLabel} (at least 500 MB required).",
                MeasuredBytes: freeBytes,
                DriveLabel: driveLabel);
        }

        return new HostPrerequisiteItem(
            Id: PrerequisiteCheckId.InstallDriveSpace,
            Status: PrerequisiteStatus.Passed,
            Severity: PrerequisiteSeverity.InstallBlocker,
            Reason: PrerequisiteReason.Passed,
            RemediationKind: PrerequisiteRemediationKind.None,
            SuggestedActions: HostRemediationActions.None,
            Title: Title,
            Detail: $"{FormatBytes(freeBytes)} available on {driveLabel}.",
            MeasuredBytes: freeBytes,
            DriveLabel: driveLabel);
    }

    private static HostPrerequisiteItem CheckSandboxStorageSpace(
        IHostPrerequisiteProbe probe,
        string? dataRootPath)
    {
        const string Title = "Sandbox storage space";
        string targetPath = !string.IsNullOrWhiteSpace(dataRootPath)
            ? dataRootPath
            : Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
        if (string.IsNullOrWhiteSpace(targetPath))
        {
            targetPath = @"C:\ProgramData";
        }

        if (!probe.TryGetDiskFreeSpace(targetPath, out ulong freeBytes, out string driveLabel))
        {
            return new HostPrerequisiteItem(
                Id: PrerequisiteCheckId.SandboxStorageSpace,
                Status: PrerequisiteStatus.Warning,
                Severity: PrerequisiteSeverity.Recommended,
                Reason: PrerequisiteReason.SandboxStorageUnavailable,
                RemediationKind: PrerequisiteRemediationKind.None,
                SuggestedActions: HostRemediationActions.None,
                Title: Title,
                Detail: @"Could not check available space on C:\ProgramData.");
        }

        if (freeBytes < RecommendedDataFreeSpaceBytes)
        {
            return new HostPrerequisiteItem(
                Id: PrerequisiteCheckId.SandboxStorageSpace,
                Status: PrerequisiteStatus.Warning,
                Severity: PrerequisiteSeverity.Recommended,
                Reason: PrerequisiteReason.SandboxStorageLowSpace,
                RemediationKind: PrerequisiteRemediationKind.None,
                SuggestedActions: HostRemediationActions.None,
                Title: Title,
                Detail: $"{FormatBytes(freeBytes)} free on {driveLabel} (20 GB or more recommended for base images and sandboxes).",
                MeasuredBytes: freeBytes,
                DriveLabel: driveLabel);
        }

        return new HostPrerequisiteItem(
            Id: PrerequisiteCheckId.SandboxStorageSpace,
            Status: PrerequisiteStatus.Passed,
            Severity: PrerequisiteSeverity.Recommended,
            Reason: PrerequisiteReason.Passed,
            RemediationKind: PrerequisiteRemediationKind.None,
            SuggestedActions: HostRemediationActions.None,
            Title: Title,
            Detail: $"{FormatBytes(freeBytes)} available on {driveLabel} for base images and sandboxes.",
            MeasuredBytes: freeBytes,
            DriveLabel: driveLabel);
    }

    private static HostPrerequisiteItem CheckNatAndFirewall(IHostPrerequisiteProbe probe)
    {
        const string Title = "Network sharing and firewall";

        bool sharedAccessExists = probe.TryQueryServiceStartType(SharedAccessServiceName, out uint sharedAccessStartType);
        bool sharedAccessEnabled = sharedAccessExists && sharedAccessStartType != Advapi32ServiceConfig.ServiceDisabled;

        bool bfeExists = probe.TryQueryServiceStartType(BfeServiceName, out uint bfeStartType);
        bool bfeEnabled = bfeExists && bfeStartType != Advapi32ServiceConfig.ServiceDisabled;
        bool bfeRunning = probe.TryQueryServiceStatus(BfeServiceName, out uint bfeState)
            && bfeState == Advapi32ServiceConfig.ServiceRunning;

        bool hasFwpuclnt = probe.SystemFileExists("fwpuclnt.dll");

        if (sharedAccessEnabled && bfeEnabled && bfeRunning && hasFwpuclnt)
        {
            return new HostPrerequisiteItem(
                Id: PrerequisiteCheckId.NatAndFirewall,
                Status: PrerequisiteStatus.Passed,
                Severity: PrerequisiteSeverity.Recommended,
                Reason: PrerequisiteReason.Passed,
                RemediationKind: PrerequisiteRemediationKind.None,
                SuggestedActions: HostRemediationActions.None,
                Title: Title,
                Detail: "Internet sharing and Windows Firewall services are ready.");
        }

        if (bfeExists && !bfeEnabled)
        {
            return new HostPrerequisiteItem(
                Id: PrerequisiteCheckId.NatAndFirewall,
                Status: PrerequisiteStatus.Warning,
                Severity: PrerequisiteSeverity.Recommended,
                Reason: PrerequisiteReason.NatFirewallBfeDisabled,
                RemediationKind: PrerequisiteRemediationKind.AutoEnable,
                SuggestedActions: HostRemediationActions.EnableBfeService,
                Title: Title,
                Detail: "Base Filtering Engine is disabled. Sandbox network isolation and internet access may not work until it is enabled.",
                RemediationCommand: EnableBfeCommand);
        }

        if (sharedAccessExists && !sharedAccessEnabled)
        {
            return new HostPrerequisiteItem(
                Id: PrerequisiteCheckId.NatAndFirewall,
                Status: PrerequisiteStatus.Warning,
                Severity: PrerequisiteSeverity.Recommended,
                Reason: PrerequisiteReason.NatFirewallSharedAccessDisabled,
                RemediationKind: PrerequisiteRemediationKind.AutoEnable,
                SuggestedActions: HostRemediationActions.EnableSharedAccessService,
                Title: Title,
                Detail: "Internet Connection Sharing is disabled. Sandboxes may not be able to reach the internet.",
                RemediationCommand: EnableSharedAccessCommand);
        }

        return new HostPrerequisiteItem(
            Id: PrerequisiteCheckId.NatAndFirewall,
            Status: PrerequisiteStatus.Warning,
            Severity: PrerequisiteSeverity.Recommended,
            Reason: PrerequisiteReason.NatFirewallComponentsMissing,
            RemediationKind: PrerequisiteRemediationKind.ManualRepair,
            SuggestedActions: HostRemediationActions.None,
            Title: Title,
            Detail: "Windows Firewall or network sharing services are not running. Sandbox internet access or filtering rules may be limited.");
    }

    private static HostPrerequisiteItem CheckSystemMemory(IHostPrerequisiteProbe probe)
    {
        const string Title = "System memory";

        if (!probe.TryGetTotalPhysicalMemoryBytes(out ulong totalBytes) || totalBytes == 0)
        {
            return new HostPrerequisiteItem(
                Id: PrerequisiteCheckId.SystemMemory,
                Status: PrerequisiteStatus.Warning,
                Severity: PrerequisiteSeverity.Recommended,
                Reason: PrerequisiteReason.SystemMemoryUnknown,
                RemediationKind: PrerequisiteRemediationKind.None,
                SuggestedActions: HostRemediationActions.None,
                Title: Title,
                Detail: "Could not determine total system memory. At least 8 GB of RAM is recommended.");
        }

        if (totalBytes < RecommendedMinPhysicalMemoryBytes)
        {
            return new HostPrerequisiteItem(
                Id: PrerequisiteCheckId.SystemMemory,
                Status: PrerequisiteStatus.Warning,
                Severity: PrerequisiteSeverity.Recommended,
                Reason: PrerequisiteReason.SystemMemoryLow,
                RemediationKind: PrerequisiteRemediationKind.None,
                SuggestedActions: HostRemediationActions.None,
                Title: Title,
                Detail: $"{FormatBytes(totalBytes)} RAM detected (8 GB or more recommended for smooth sandbox performance).",
                MeasuredBytes: totalBytes);
        }

        return new HostPrerequisiteItem(
            Id: PrerequisiteCheckId.SystemMemory,
            Status: PrerequisiteStatus.Passed,
            Severity: PrerequisiteSeverity.Recommended,
            Reason: PrerequisiteReason.Passed,
            RemediationKind: PrerequisiteRemediationKind.None,
            SuggestedActions: HostRemediationActions.None,
            Title: Title,
            Detail: $"{FormatBytes(totalBytes)} RAM detected.",
            MeasuredBytes: totalBytes);
    }

    private static HostPrerequisiteItem CheckGpuAcceleration(IHostPrerequisiteProbe probe)
    {
        const string Title = "Graphics acceleration";
        int deviceCount = probe.CountPartitionableGpuInterfaces();

        if (deviceCount > 0)
        {
            string detail = deviceCount == 1
                ? "1 compatible GPU detected for hardware-accelerated sandboxes."
                : $"{deviceCount} compatible GPUs detected for hardware-accelerated sandboxes.";

            return new HostPrerequisiteItem(
                Id: PrerequisiteCheckId.GpuAcceleration,
                Status: PrerequisiteStatus.Passed,
                Severity: PrerequisiteSeverity.Recommended,
                Reason: PrerequisiteReason.Passed,
                RemediationKind: PrerequisiteRemediationKind.None,
                SuggestedActions: HostRemediationActions.None,
                Title: Title,
                Detail: detail,
                DeviceCount: deviceCount);
        }

        return new HostPrerequisiteItem(
            Id: PrerequisiteCheckId.GpuAcceleration,
            Status: PrerequisiteStatus.Warning,
            Severity: PrerequisiteSeverity.Recommended,
            Reason: PrerequisiteReason.GpuAccelerationUnavailable,
            RemediationKind: PrerequisiteRemediationKind.None,
            SuggestedActions: HostRemediationActions.None,
            Title: Title,
            Detail: "No compatible GPU detected for hardware acceleration. Sandboxes will use software graphics rendering.",
            DeviceCount: 0);
    }

    private static string FormatEnglishEditionLabel(string editionKey) => editionKey switch
    {
        "Home" => "Home",
        "Pro" => "Pro",
        "ProWorkstation" => "Pro for Workstations",
        "ProEducation" => "Pro Education",
        "Enterprise" => "Enterprise",
        "IoTEnterprise" => "IoT Enterprise",
        "Education" => "Education",
        _ => editionKey,
    };

    private static void TryDeleteMarkerFile(string markerPath)
    {
        try
        {
            if (File.Exists(markerPath))
            {
                File.Delete(markerPath);
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
        }
    }

    private static string? ResolveNearestExistingAncestor(string rawPath)
    {
        string trimmed = rawPath.Trim().Trim('"');
        if (string.IsNullOrWhiteSpace(trimmed))
        {
            return null;
        }

        string fullPath;
        try
        {
            fullPath = Path.GetFullPath(trimmed);
        }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException)
        {
            return null;
        }

        string? current = fullPath;
        while (!string.IsNullOrEmpty(current))
        {
            if (Directory.Exists(current))
            {
                return current;
            }

            string? parent = Path.GetDirectoryName(current);
            if (string.Equals(parent, current, StringComparison.OrdinalIgnoreCase))
            {
                break;
            }

            current = parent;
        }

        return null;
    }

    private static string ExtractDriveLabel(string existingPath)
    {
        string? root = Path.GetPathRoot(existingPath);
        if (string.IsNullOrWhiteSpace(root))
        {
            return existingPath;
        }

        return root.TrimEnd('\\', '/');
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct MemoryStatusEx
    {
        public uint Length;
        public uint MemoryLoad;
        public ulong TotalPhys;
        public ulong AvailPhys;
        public ulong TotalPageFile;
        public ulong AvailPageFile;
        public ulong TotalVirtual;
        public ulong AvailVirtual;
        public ulong AvailExtendedVirtual;
    }

    [LibraryImport("kernel32.dll", EntryPoint = "IsProcessorFeaturePresent")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial int IsProcessorFeaturePresentNative(uint processorFeature);

    [LibraryImport("kernel32.dll", SetLastError = true, StringMarshalling = StringMarshalling.Utf16)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial int GetDiskFreeSpaceExW(
        string? lpDirectoryName,
        out ulong lpFreeBytesAvailableToCaller,
        out ulong lpTotalNumberOfBytes,
        out ulong lpTotalNumberOfFreeBytes);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial int GlobalMemoryStatusEx(ref MemoryStatusEx lpBuffer);

    [LibraryImport("kernel32.dll", EntryPoint = "GetTickCount64")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial ulong GetTickCount64Raw();

    private static long GetTickCount64Native() => unchecked((long)GetTickCount64Raw());

    private sealed class WindowsHostPrerequisiteProbe : IHostPrerequisiteProbe, IDisposable
    {
        private const string CurrentVersionSubKeyPath = @"SOFTWARE\Microsoft\Windows NT\CurrentVersion";
        private const string CbsPackagesPendingSubKeyPath = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\PackagesPending";
        private const string CbsPackagesSubKeyPath = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\Packages";

        private readonly string _systemDir = Environment.SystemDirectory;
        private readonly SafeScmHandle? _scmHandle;

        public WindowsHostPrerequisiteProbe(bool openScm)
        {
            _scmHandle = openScm ? Advapi32ServiceConfig.TryOpenReadOnlyScManager() : null;
        }

        public bool IsWindows => OperatingSystem.IsWindows();

        public bool Is64BitOperatingSystem => Environment.Is64BitOperatingSystem;

        public Architecture OsArchitecture => RuntimeInformation.OSArchitecture;

        public Version OsVersion => Environment.OSVersion.Version;

        public bool IsX86BaseSupported => X86Base.IsSupported;

        public (string? EditionId, string? ProductName) ReadWindowsEditionInfo()
        {
            try
            {
                using RegistryKey? key = Registry.LocalMachine.OpenSubKey(CurrentVersionSubKeyPath, writable: false);
                if (key is null)
                {
                    return (null, null);
                }

                string? editionId = key.GetValue("EditionID") as string;
                string? productName = key.GetValue("ProductName") as string;
                return (editionId, productName);
            }
            catch (Exception ex) when (ex is UnauthorizedAccessException or System.Security.SecurityException or IOException)
            {
                return (null, null);
            }
        }

        public (int Eax, int Ebx, int Ecx, int Edx) CpuId(int functionId, int subFunctionId)
        {
            return X86Base.CpuId(functionId, subFunctionId);
        }

        public bool IsProcessorFeaturePresent(uint processorFeature)
        {
            return IsProcessorFeaturePresentNative(processorFeature) != 0;
        }

        public bool TryQueryServiceStatus(string serviceName, out uint currentState)
        {
            nint rawScm = _scmHandle?.DangerousGetHandle() ?? nint.Zero;
            return Advapi32ServiceConfig.TryQueryServiceStatus(rawScm, serviceName, out currentState);
        }

        public bool TryQueryServiceStartType(string serviceName, out uint startType)
        {
            nint rawScm = _scmHandle?.DangerousGetHandle() ?? nint.Zero;
            return Advapi32ServiceConfig.TryQueryServiceStartType(rawScm, serviceName, out startType);
        }

        public bool TryProbeSystemLibrary(string dllFileName)
        {
            string fullPath = Path.Combine(_systemDir, dllFileName);
            if (!File.Exists(fullPath))
            {
                return false;
            }

            if (!NativeLibrary.TryLoad(fullPath, out nint handle))
            {
                return false;
            }

            NativeLibrary.Free(handle);
            return true;
        }

        public bool SystemFileExists(string fileName)
        {
            return File.Exists(Path.Combine(_systemDir, fileName));
        }

        public bool TryGetDiskFreeSpace(string targetPath, out ulong freeBytes, out string driveLabel)
        {
            freeBytes = 0;
            driveLabel = string.Empty;

            string? existingAncestor = ResolveNearestExistingAncestor(targetPath);
            if (existingAncestor is null
                || GetDiskFreeSpaceExW(existingAncestor, out freeBytes, out _, out _) == 0)
            {
                return false;
            }

            driveLabel = ExtractDriveLabel(existingAncestor);
            return true;
        }

        public unsafe bool TryGetTotalPhysicalMemoryBytes(out ulong totalBytes)
        {
            var memoryStatus = new MemoryStatusEx
            {
                Length = (uint)sizeof(MemoryStatusEx),
            };

            if (GlobalMemoryStatusEx(ref memoryStatus) == 0 || memoryStatus.TotalPhys == 0)
            {
                totalBytes = 0;
                return false;
            }

            totalBytes = memoryStatus.TotalPhys;
            return true;
        }

        public int CountPartitionableGpuInterfaces()
        {
            try
            {
                return GpuDiscovery.EnumeratePartitionableGpus().Count;
            }
            catch (Exception ex) when (ex is DllNotFoundException or EntryPointNotFoundException or BadImageFormatException)
            {
                return 0;
            }
        }

        public bool IsVirtualMachinePlatformEnablePending()
        {
            try
            {
                using RegistryKey hklm = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);

                // 1. Check CBS PackagesPending strictly for VirtualMachinePlatform packages (ignoring generic WU patches).
                using (RegistryKey? pendingKey = hklm.OpenSubKey(CbsPackagesPendingSubKeyPath, writable: false))
                {
                    if (pendingKey is not null)
                    {
                        string[] pendingNames = pendingKey.GetSubKeyNames();
                        for (int i = 0; i < pendingNames.Length; i++)
                        {
                            string name = pendingNames[i];
                            if (!IsActiveVirtualMachinePlatformCbsPackageName(name))
                            {
                                continue;
                            }

                            using RegistryKey? pkg = pendingKey.OpenSubKey(name, writable: false);
                            int state = pkg?.GetValue("CurrentState") is int s ? s : CbsStateInstallPending;
                            if (state != 0 && state != CbsStateUninstallPending && state != CbsStateSuperseded)
                            {
                                return true;
                            }
                        }
                    }
                }

                // 2. Check CBS Packages strictly for VirtualMachinePlatform entries in InstallPending/StagePending state.
                using (RegistryKey? packagesKey = hklm.OpenSubKey(CbsPackagesSubKeyPath, writable: false))
                {
                    if (packagesKey is not null)
                    {
                        string[] packageNames = packagesKey.GetSubKeyNames();
                        for (int i = 0; i < packageNames.Length; i++)
                        {
                            string name = packageNames[i];
                            if (!IsActiveVirtualMachinePlatformCbsPackageName(name))
                            {
                                continue;
                            }

                            using RegistryKey? pkg = packagesKey.OpenSubKey(name, writable: false);
                            if (pkg?.GetValue("CurrentState") is int state
                                && (state == CbsStateInstallPending || state == CbsStateStagePending))
                            {
                                return true;
                            }
                        }
                    }
                }
            }
            catch (Exception ex) when (ex is UnauthorizedAccessException or System.Security.SecurityException or IOException)
            {
            }

            return false;
        }

        public long GetTickCount64() => GetTickCount64Native();

        public DateTimeOffset GetUtcNow() => DateTimeOffset.UtcNow;

        public void Dispose()
        {
            _scmHandle?.Dispose();
        }

        private static bool IsActiveVirtualMachinePlatformCbsPackageName(string packageName)
        {
            return packageName.Contains("VirtualMachinePlatform", StringComparison.OrdinalIgnoreCase)
                && !packageName.Contains("-Disabled-", StringComparison.OrdinalIgnoreCase);
        }
    }
}
