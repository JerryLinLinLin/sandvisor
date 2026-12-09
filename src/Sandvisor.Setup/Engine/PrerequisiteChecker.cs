using System.Globalization;
using System.Runtime.InteropServices;
using System.Runtime.Intrinsics.X86;
using Sandvisor.Setup.Interop;

namespace Sandvisor.Setup.Engine;

internal enum PrerequisiteCheckId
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

internal enum PrerequisiteStatus
{
    Passed = 0,
    Warning = 1,
    Failed = 2,
}

internal enum PrerequisiteReason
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
}

internal sealed record PrerequisiteItem(
    PrerequisiteCheckId Id,
    PrerequisiteStatus Status,
    PrerequisiteReason Reason,
    string Title,
    string Detail,
    string? RemediationCommand = null,
    int OsBuildNumber = 0,
    string? DetectedArchitecture = null,
    ulong MeasuredBytes = 0,
    string? DriveLabel = null,
    int DeviceCount = 0,
    string? MissingComponents = null);

internal sealed record PrerequisiteReport(
    IReadOnlyList<PrerequisiteItem> RequiredChecks,
    IReadOnlyList<PrerequisiteItem> RecommendedChecks,
    bool CanInstall,
    bool HasWarnings,
    int FailedRequiredCount,
    int WarningCount);

internal static class PrerequisiteChecker
{
    private const int Windows11MinBuild = 22000;
    private const ulong MinInstallFreeSpaceBytes = 500UL * 1024 * 1024;
    private const ulong RecommendedDataFreeSpaceBytes = 20UL * 1024 * 1024 * 1024;
    private const ulong RecommendedMinPhysicalMemoryBytes = 15UL * 512 * 1024 * 1024; // 7.5 GiB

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

    private const int MaxGpuEnumerationRetries = 3;

    // Win32 GUID_DEVINTERFACE_GPUPARAV
    private static readonly Guid s_gpuParavInterfaceClass = new("064092b3-625e-43bf-9eb5-dc845897dd59");

    public static PrerequisiteReport Evaluate(string? installDirectory = null)
    {
        string systemDir = Environment.SystemDirectory;
        using SafeServiceHandle? scmHandle = ServiceControlManager.TryOpenReadOnlyScManager();
        nint rawScm = scmHandle?.DangerousGetHandle() ?? nint.Zero;

        PrerequisiteItem[] requiredChecks =
        [
            CheckWindowsVersion(),
            CheckHardwareVirtualization(rawScm),
            CheckVirtualMachinePlatform(systemDir, rawScm),
            CheckVirtualNetworking(systemDir, rawScm),
            CheckWindowsComponents(systemDir),
            CheckInstallDriveSpace(installDirectory),
        ];

        PrerequisiteItem[] recommendedChecks =
        [
            CheckSandboxStorageSpace(),
            CheckNatAndFirewall(systemDir, rawScm),
            CheckSystemMemory(),
            CheckGpuAcceleration(),
        ];

        int failedRequiredCount = 0;
        for (int i = 0; i < requiredChecks.Length; i++)
        {
            if (requiredChecks[i].Status != PrerequisiteStatus.Passed)
            {
                failedRequiredCount++;
            }
        }

        int warningCount = 0;
        for (int i = 0; i < recommendedChecks.Length; i++)
        {
            if (recommendedChecks[i].Status != PrerequisiteStatus.Passed)
            {
                warningCount++;
            }
        }

        if (failedRequiredCount > 0 || warningCount > 0)
        {
            for (int i = 0; i < requiredChecks.Length; i++)
            {
                if (requiredChecks[i].Status != PrerequisiteStatus.Passed)
                {
                    SetupDiagnosticLog.Error(string.Create(
                        CultureInfo.InvariantCulture,
                        $"Prerequisite failed [{requiredChecks[i].Id}/{requiredChecks[i].Reason}]: {requiredChecks[i].Title} - {requiredChecks[i].Detail}"));
                }
            }

            for (int i = 0; i < recommendedChecks.Length; i++)
            {
                if (recommendedChecks[i].Status != PrerequisiteStatus.Passed)
                {
                    SetupDiagnosticLog.Warning(string.Create(
                        CultureInfo.InvariantCulture,
                        $"Prerequisite warning [{recommendedChecks[i].Id}/{recommendedChecks[i].Reason}]: {recommendedChecks[i].Title} - {recommendedChecks[i].Detail}"));
                }
            }
        }

        return new PrerequisiteReport(
            RequiredChecks: requiredChecks,
            RecommendedChecks: recommendedChecks,
            CanInstall: failedRequiredCount == 0,
            HasWarnings: warningCount > 0,
            FailedRequiredCount: failedRequiredCount,
            WarningCount: warningCount);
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

    private static PrerequisiteItem CheckWindowsVersion()
    {
        const string Title = "Windows 11 (64-bit)";
        Version osVersion = Environment.OSVersion.Version;
        int buildNumber = osVersion.Build;
        bool isWindows = OperatingSystem.IsWindows();
        Architecture architecture = RuntimeInformation.OSArchitecture;
        bool isX64 = Environment.Is64BitOperatingSystem && architecture == Architecture.X64;

        if (!isWindows || !isX64)
        {
            string detectedArch = architecture.ToString().ToUpperInvariant();
            return new PrerequisiteItem(
                Id: PrerequisiteCheckId.WindowsVersion,
                Status: PrerequisiteStatus.Failed,
                Reason: PrerequisiteReason.WindowsUnsupportedArchitecture,
                Title: Title,
                Detail: $"64-bit x64 Windows 11 is required (detected {detectedArch}).",
                OsBuildNumber: buildNumber,
                DetectedArchitecture: detectedArch);
        }

        if (osVersion.Major < 10 || buildNumber < Windows11MinBuild)
        {
            return new PrerequisiteItem(
                Id: PrerequisiteCheckId.WindowsVersion,
                Status: PrerequisiteStatus.Failed,
                Reason: PrerequisiteReason.WindowsBuildTooOld,
                Title: Title,
                Detail: $"Windows 11 Build {Windows11MinBuild} or newer is required (detected Build {buildNumber}).",
                OsBuildNumber: buildNumber);
        }

        return new PrerequisiteItem(
            Id: PrerequisiteCheckId.WindowsVersion,
            Status: PrerequisiteStatus.Passed,
            Reason: PrerequisiteReason.Passed,
            Title: Title,
            Detail: $"Windows 11 x64 (Build {buildNumber}).",
            OsBuildNumber: buildNumber);
    }

    private static PrerequisiteItem CheckHardwareVirtualization(nint scmHandle)
    {
        const string Title = "Hardware virtualization";

        if (!X86Base.IsSupported)
        {
            return new PrerequisiteItem(
                Id: PrerequisiteCheckId.HardwareVirtualization,
                Status: PrerequisiteStatus.Failed,
                Reason: PrerequisiteReason.VirtualizationUnsupportedArchitecture,
                Title: Title,
                Detail: "An x64 processor with hardware virtualization is required.");
        }

        (int _, int _, int leaf1Ecx, int _) = X86Base.CpuId(0x00000001, 0);
        bool hypervisorPresent = ((uint)leaf1Ecx & HypervisorPresentBit) != 0;

        bool isRootHypervisorActive = false;
        if (hypervisorPresent)
        {
            (int maxLeaf, int vendorEbx, int vendorEcx, int vendorEdx) = X86Base.CpuId(unchecked((int)0x40000000), 0);
            bool isMicrosoftHv = (uint)maxLeaf >= MinHypervisorLeaf
                && vendorEbx == MicrosoftHvEbx
                && vendorEcx == MicrosoftHvEcx
                && vendorEdx == MicrosoftHvEdx;

            if (isMicrosoftHv)
            {
                (int interfaceEax, int _, int _, int _) = X86Base.CpuId(unchecked((int)0x40000001), 0);
                if (interfaceEax == MicrosoftHvInterfaceId)
                {
                    (int _, int privilegeEbx, int _, int _) = X86Base.CpuId(unchecked((int)0x40000003), 0);
                    isRootHypervisorActive = (privilegeEbx & CreatePartitionsFlag) != 0;
                }
            }
        }

        if (isRootHypervisorActive)
        {
            bool vidRunning = ServiceControlManager.TryQueryServiceStatus(scmHandle, VidDriverServiceName, out uint vidState)
                && vidState == Advapi32.SERVICE_RUNNING;

            if (vidRunning)
            {
                return new PrerequisiteItem(
                    Id: PrerequisiteCheckId.HardwareVirtualization,
                    Status: PrerequisiteStatus.Passed,
                    Reason: PrerequisiteReason.Passed,
                    Title: Title,
                    Detail: "Hardware virtualization and the Windows hypervisor are active.");
            }

            return new PrerequisiteItem(
                Id: PrerequisiteCheckId.HardwareVirtualization,
                Status: PrerequisiteStatus.Failed,
                Reason: PrerequisiteReason.VirtualizationDriverNotRunning,
                Title: Title,
                Detail: "The Windows virtualization driver is not running. Enable Virtual Machine Platform and restart your PC.",
                RemediationCommand: EnableVirtualMachinePlatformCommand);
        }

        // Only query IsProcessorFeaturePresent when the root hypervisor is inactive, because
        // Windows VBS / Memory Integrity masks VMX/SVM bits when the hypervisor is running.
        bool virtFirmwareEnabled = Kernel32.IsProcessorFeaturePresent(Kernel32.PF_VIRT_FIRMWARE_ENABLED) != 0;
        bool slatSupported = Kernel32.IsProcessorFeaturePresent(Kernel32.PF_SECOND_LEVEL_ADDRESS_TRANSLATION) != 0;

        if (virtFirmwareEnabled && slatSupported)
        {
            return new PrerequisiteItem(
                Id: PrerequisiteCheckId.HardwareVirtualization,
                Status: PrerequisiteStatus.Failed,
                Reason: PrerequisiteReason.HypervisorNotRunning,
                Title: Title,
                Detail: "Hardware virtualization is enabled, but the Windows hypervisor is not running. Run the command below and restart your PC.",
                RemediationCommand: EnableHypervisorLaunchCommand);
        }

        if (!virtFirmwareEnabled && hypervisorPresent)
        {
            return new PrerequisiteItem(
                Id: PrerequisiteCheckId.HardwareVirtualization,
                Status: PrerequisiteStatus.Failed,
                Reason: PrerequisiteReason.NestedVirtualizationUnavailable,
                Title: Title,
                Detail: "Running inside a virtual machine without nested virtualization. Enable nested virtualization on the host or install on a physical PC.");
        }

        if (!virtFirmwareEnabled)
        {
            return new PrerequisiteItem(
                Id: PrerequisiteCheckId.HardwareVirtualization,
                Status: PrerequisiteStatus.Failed,
                Reason: PrerequisiteReason.BiosVirtualizationDisabled,
                Title: Title,
                Detail: "Hardware virtualization (Intel VT-x or AMD-V) is disabled in BIOS or UEFI settings. Enable it and restart your PC.");
        }

        return new PrerequisiteItem(
            Id: PrerequisiteCheckId.HardwareVirtualization,
            Status: PrerequisiteStatus.Failed,
            Reason: PrerequisiteReason.SlatNotSupported,
            Title: Title,
            Detail: "Processor does not support Second Level Address Translation (SLAT), which is required for hardware-isolated sandboxes.");
    }

    private static PrerequisiteItem CheckVirtualMachinePlatform(string systemDir, nint scmHandle)
    {
        const string Title = "Virtual Machine Platform";

        bool hasComputeCore = TryProbeSystemLibrary(systemDir, "computecore.dll");
        bool hasVmwp = File.Exists(Path.Combine(systemDir, "vmwp.exe"));
        bool vmComputeExists = ServiceControlManager.TryQueryServiceStartType(
            scmHandle,
            VmComputeServiceName,
            out uint vmComputeStartType);
        bool vmComputeEnabled = vmComputeExists && vmComputeStartType != Advapi32.SERVICE_DISABLED;
        bool hvSocketRunning = ServiceControlManager.TryQueryServiceStatus(
                scmHandle,
                HvSocketControlServiceName,
                out uint hvSocketState)
            && hvSocketState == Advapi32.SERVICE_RUNNING;

        if (hasComputeCore && hasVmwp && vmComputeEnabled && hvSocketRunning)
        {
            return new PrerequisiteItem(
                Id: PrerequisiteCheckId.VirtualMachinePlatform,
                Status: PrerequisiteStatus.Passed,
                Reason: PrerequisiteReason.Passed,
                Title: Title,
                Detail: "Virtual Machine Platform and host compute services are ready.");
        }

        if (!hasComputeCore || !hasVmwp || !vmComputeExists)
        {
            return new PrerequisiteItem(
                Id: PrerequisiteCheckId.VirtualMachinePlatform,
                Status: PrerequisiteStatus.Failed,
                Reason: PrerequisiteReason.VirtualMachinePlatformMissing,
                Title: Title,
                Detail: "Windows Virtual Machine Platform is not installed. Enable it as administrator and restart your PC.",
                RemediationCommand: EnableVirtualMachinePlatformCommand);
        }

        if (!vmComputeEnabled)
        {
            return new PrerequisiteItem(
                Id: PrerequisiteCheckId.VirtualMachinePlatform,
                Status: PrerequisiteStatus.Failed,
                Reason: PrerequisiteReason.VmComputeDisabled,
                Title: Title,
                Detail: "The Hyper-V Host Compute Service is disabled. Re-enable it before installing.",
                RemediationCommand: EnableVmComputeCommand);
        }

        return new PrerequisiteItem(
            Id: PrerequisiteCheckId.VirtualMachinePlatform,
            Status: PrerequisiteStatus.Failed,
            Reason: PrerequisiteReason.HvSocketControlNotRunning,
            Title: Title,
            Detail: "The virtual machine communication driver is not running. Enable Virtual Machine Platform and restart your PC.",
            RemediationCommand: EnableVirtualMachinePlatformCommand);
    }

    private static PrerequisiteItem CheckVirtualNetworking(string systemDir, nint scmHandle)
    {
        const string Title = "Virtual networking";

        bool hasComputeNetwork = TryProbeSystemLibrary(systemDir, "computenetwork.dll");
        bool hnsExists = ServiceControlManager.TryQueryServiceStartType(scmHandle, HnsServiceName, out uint hnsStartType);
        bool hnsEnabled = hnsExists && hnsStartType != Advapi32.SERVICE_DISABLED;

        if (hasComputeNetwork && hnsEnabled)
        {
            return new PrerequisiteItem(
                Id: PrerequisiteCheckId.VirtualNetworking,
                Status: PrerequisiteStatus.Passed,
                Reason: PrerequisiteReason.Passed,
                Title: Title,
                Detail: "Host virtual networking service is available.");
        }

        if (!hasComputeNetwork || !hnsExists)
        {
            return new PrerequisiteItem(
                Id: PrerequisiteCheckId.VirtualNetworking,
                Status: PrerequisiteStatus.Failed,
                Reason: PrerequisiteReason.VirtualNetworkingMissing,
                Title: Title,
                Detail: "Windows virtual networking components are missing. Enable Virtual Machine Platform and restart your PC.",
                RemediationCommand: EnableVirtualMachinePlatformCommand);
        }

        return new PrerequisiteItem(
            Id: PrerequisiteCheckId.VirtualNetworking,
            Status: PrerequisiteStatus.Failed,
            Reason: PrerequisiteReason.HnsDisabled,
            Title: Title,
            Detail: "The Host Network Service is disabled. Re-enable it before installing.",
            RemediationCommand: EnableHnsCommand);
    }

    private static PrerequisiteItem CheckWindowsComponents(string systemDir)
    {
        const string Title = "Windows disk and display components";
        var missing = new List<string>(5);

        if (!TryProbeSystemLibrary(systemDir, "virtdisk.dll"))
        {
            missing.Add("virtdisk.dll");
        }

        if (!File.Exists(Path.Combine(systemDir, "mstscax.dll")))
        {
            missing.Add("mstscax.dll");
        }

        if (!File.Exists(Path.Combine(systemDir, "dism.exe")))
        {
            missing.Add("dism.exe");
        }

        if (!File.Exists(Path.Combine(systemDir, "diskpart.exe")))
        {
            missing.Add("diskpart.exe");
        }

        if (!File.Exists(Path.Combine(systemDir, "bcdedit.exe")))
        {
            missing.Add("bcdedit.exe");
        }

        if (missing.Count == 0)
        {
            return new PrerequisiteItem(
                Id: PrerequisiteCheckId.WindowsComponents,
                Status: PrerequisiteStatus.Passed,
                Reason: PrerequisiteReason.Passed,
                Title: Title,
                Detail: "Required Windows disk and seamless window components are present.");
        }

        string missingList = string.Join(", ", missing);
        return new PrerequisiteItem(
            Id: PrerequisiteCheckId.WindowsComponents,
            Status: PrerequisiteStatus.Failed,
            Reason: PrerequisiteReason.WindowsComponentsMissing,
            Title: Title,
            Detail: $"Required Windows system files are missing ({missingList}). Repair Windows system files and try again.",
            RemediationCommand: SystemFileCheckCommand,
            MissingComponents: missingList);
    }

    private static PrerequisiteItem CheckInstallDriveSpace(string? installDirectory)
    {
        const string Title = "Install drive space";
        string targetPath = string.IsNullOrWhiteSpace(installDirectory)
            ? InstallerEngine.DefaultInstallDirectory
            : installDirectory;

        string? existingAncestor = ResolveNearestExistingAncestor(targetPath);
        if (existingAncestor is null
            || Kernel32.GetDiskFreeSpaceExW(existingAncestor, out ulong freeBytes, out _, out _) == 0)
        {
            return new PrerequisiteItem(
                Id: PrerequisiteCheckId.InstallDriveSpace,
                Status: PrerequisiteStatus.Failed,
                Reason: PrerequisiteReason.InstallDriveUnavailable,
                Title: Title,
                Detail: "The selected install drive could not be accessed. Choose a valid local drive.");
        }

        string driveLabel = ExtractDriveLabel(existingAncestor);
        if (freeBytes < MinInstallFreeSpaceBytes)
        {
            return new PrerequisiteItem(
                Id: PrerequisiteCheckId.InstallDriveSpace,
                Status: PrerequisiteStatus.Failed,
                Reason: PrerequisiteReason.InstallDriveLowSpace,
                Title: Title,
                Detail: $"Only {FormatBytes(freeBytes)} free on {driveLabel} (at least 500 MB required).",
                MeasuredBytes: freeBytes,
                DriveLabel: driveLabel);
        }

        return new PrerequisiteItem(
            Id: PrerequisiteCheckId.InstallDriveSpace,
            Status: PrerequisiteStatus.Passed,
            Reason: PrerequisiteReason.Passed,
            Title: Title,
            Detail: $"{FormatBytes(freeBytes)} available on {driveLabel}.",
            MeasuredBytes: freeBytes,
            DriveLabel: driveLabel);
    }

    private static PrerequisiteItem CheckSandboxStorageSpace()
    {
        const string Title = "Sandbox storage space";
        string programDataPath = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
        if (string.IsNullOrWhiteSpace(programDataPath))
        {
            programDataPath = @"C:\ProgramData";
        }

        string? existingAncestor = ResolveNearestExistingAncestor(programDataPath);
        if (existingAncestor is null
            || Kernel32.GetDiskFreeSpaceExW(existingAncestor, out ulong freeBytes, out _, out _) == 0)
        {
            return new PrerequisiteItem(
                Id: PrerequisiteCheckId.SandboxStorageSpace,
                Status: PrerequisiteStatus.Warning,
                Reason: PrerequisiteReason.SandboxStorageUnavailable,
                Title: Title,
                Detail: @"Could not check available space on C:\ProgramData.");
        }

        string driveLabel = ExtractDriveLabel(existingAncestor);
        if (freeBytes < RecommendedDataFreeSpaceBytes)
        {
            return new PrerequisiteItem(
                Id: PrerequisiteCheckId.SandboxStorageSpace,
                Status: PrerequisiteStatus.Warning,
                Reason: PrerequisiteReason.SandboxStorageLowSpace,
                Title: Title,
                Detail: $"{FormatBytes(freeBytes)} free on {driveLabel} (20 GB or more recommended for base images and sandboxes).",
                MeasuredBytes: freeBytes,
                DriveLabel: driveLabel);
        }

        return new PrerequisiteItem(
            Id: PrerequisiteCheckId.SandboxStorageSpace,
            Status: PrerequisiteStatus.Passed,
            Reason: PrerequisiteReason.Passed,
            Title: Title,
            Detail: $"{FormatBytes(freeBytes)} available on {driveLabel} for base images and sandboxes.",
            MeasuredBytes: freeBytes,
            DriveLabel: driveLabel);
    }

    private static PrerequisiteItem CheckNatAndFirewall(string systemDir, nint scmHandle)
    {
        const string Title = "Network sharing and firewall";

        bool sharedAccessExists = ServiceControlManager.TryQueryServiceStartType(
            scmHandle,
            SharedAccessServiceName,
            out uint sharedAccessStartType);
        bool sharedAccessEnabled = sharedAccessExists && sharedAccessStartType != Advapi32.SERVICE_DISABLED;

        bool bfeExists = ServiceControlManager.TryQueryServiceStartType(
            scmHandle,
            BfeServiceName,
            out uint bfeStartType);
        bool bfeEnabled = bfeExists && bfeStartType != Advapi32.SERVICE_DISABLED;
        bool bfeRunning = ServiceControlManager.TryQueryServiceStatus(
                scmHandle,
                BfeServiceName,
                out uint bfeState)
            && bfeState == Advapi32.SERVICE_RUNNING;

        bool hasFwpuclnt = File.Exists(Path.Combine(systemDir, "fwpuclnt.dll"));

        if (sharedAccessEnabled && bfeEnabled && bfeRunning && hasFwpuclnt)
        {
            return new PrerequisiteItem(
                Id: PrerequisiteCheckId.NatAndFirewall,
                Status: PrerequisiteStatus.Passed,
                Reason: PrerequisiteReason.Passed,
                Title: Title,
                Detail: "Internet sharing and Windows Firewall services are ready.");
        }

        if (bfeExists && !bfeEnabled)
        {
            return new PrerequisiteItem(
                Id: PrerequisiteCheckId.NatAndFirewall,
                Status: PrerequisiteStatus.Warning,
                Reason: PrerequisiteReason.NatFirewallBfeDisabled,
                Title: Title,
                Detail: "Base Filtering Engine is disabled. Sandbox network isolation and internet access may not work until it is enabled.",
                RemediationCommand: EnableBfeCommand);
        }

        if (sharedAccessExists && !sharedAccessEnabled)
        {
            return new PrerequisiteItem(
                Id: PrerequisiteCheckId.NatAndFirewall,
                Status: PrerequisiteStatus.Warning,
                Reason: PrerequisiteReason.NatFirewallSharedAccessDisabled,
                Title: Title,
                Detail: "Internet Connection Sharing is disabled. Sandboxes may not be able to reach the internet.",
                RemediationCommand: EnableSharedAccessCommand);
        }

        return new PrerequisiteItem(
            Id: PrerequisiteCheckId.NatAndFirewall,
            Status: PrerequisiteStatus.Warning,
            Reason: PrerequisiteReason.NatFirewallComponentsMissing,
            Title: Title,
            Detail: "Windows Firewall or network sharing services are not running. Sandbox internet access or filtering rules may be limited.");
    }

    private static unsafe PrerequisiteItem CheckSystemMemory()
    {
        const string Title = "System memory";

        var memoryStatus = new Kernel32.MEMORYSTATUSEX
        {
            dwLength = (uint)sizeof(Kernel32.MEMORYSTATUSEX),
        };

        if (Kernel32.GlobalMemoryStatusEx(ref memoryStatus) == 0 || memoryStatus.ullTotalPhys == 0)
        {
            return new PrerequisiteItem(
                Id: PrerequisiteCheckId.SystemMemory,
                Status: PrerequisiteStatus.Warning,
                Reason: PrerequisiteReason.SystemMemoryUnknown,
                Title: Title,
                Detail: "Could not determine total system memory. At least 8 GB of RAM is recommended.");
        }

        ulong totalBytes = memoryStatus.ullTotalPhys;
        if (totalBytes < RecommendedMinPhysicalMemoryBytes)
        {
            return new PrerequisiteItem(
                Id: PrerequisiteCheckId.SystemMemory,
                Status: PrerequisiteStatus.Warning,
                Reason: PrerequisiteReason.SystemMemoryLow,
                Title: Title,
                Detail: $"{FormatBytes(totalBytes)} RAM detected (8 GB or more recommended for smooth sandbox performance).",
                MeasuredBytes: totalBytes);
        }

        return new PrerequisiteItem(
            Id: PrerequisiteCheckId.SystemMemory,
            Status: PrerequisiteStatus.Passed,
            Reason: PrerequisiteReason.Passed,
            Title: Title,
            Detail: $"{FormatBytes(totalBytes)} RAM detected.",
            MeasuredBytes: totalBytes);
    }

    private static PrerequisiteItem CheckGpuAcceleration()
    {
        const string Title = "Graphics acceleration";
        int deviceCount = CountPartitionableGpuInterfaces();

        if (deviceCount > 0)
        {
            string detail = deviceCount == 1
                ? "1 compatible GPU detected for hardware-accelerated sandboxes."
                : $"{deviceCount} compatible GPUs detected for hardware-accelerated sandboxes.";

            return new PrerequisiteItem(
                Id: PrerequisiteCheckId.GpuAcceleration,
                Status: PrerequisiteStatus.Passed,
                Reason: PrerequisiteReason.Passed,
                Title: Title,
                Detail: detail,
                DeviceCount: deviceCount);
        }

        return new PrerequisiteItem(
            Id: PrerequisiteCheckId.GpuAcceleration,
            Status: PrerequisiteStatus.Warning,
            Reason: PrerequisiteReason.GpuAccelerationUnavailable,
            Title: Title,
            Detail: "No compatible GPU detected for hardware acceleration. Sandboxes will use software graphics rendering.",
            DeviceCount: 0);
    }

    private static unsafe int CountPartitionableGpuInterfaces()
    {
        for (int attempt = 0; attempt < MaxGpuEnumerationRetries; attempt++)
        {
            uint sizeResult = CfgMgr32.CM_Get_Device_Interface_List_SizeW(
                out uint requiredChars,
                in s_gpuParavInterfaceClass,
                pDeviceId: null,
                CfgMgr32.CM_GET_DEVICE_INTERFACE_LIST_PRESENT);

            if (sizeResult != CfgMgr32.CR_SUCCESS || requiredChars <= 1)
            {
                return 0;
            }

            char[] buffer = new char[requiredChars];
            uint listResult;
            fixed (char* bufferPtr = buffer)
            {
                listResult = CfgMgr32.CM_Get_Device_Interface_ListW(
                    in s_gpuParavInterfaceClass,
                    pDeviceId: null,
                    bufferPtr,
                    requiredChars,
                    CfgMgr32.CM_GET_DEVICE_INTERFACE_LIST_PRESENT);
            }

            if (listResult == CfgMgr32.CR_BUFFER_SMALL)
            {
                continue;
            }

            if (listResult != CfgMgr32.CR_SUCCESS)
            {
                return 0;
            }

            return CountMultiSzEntries(buffer);
        }

        return 0;
    }

    private static int CountMultiSzEntries(ReadOnlySpan<char> buffer)
    {
        int count = 0;
        int start = 0;

        while (start < buffer.Length)
        {
            int nullOffset = buffer[start..].IndexOf('\0');
            if (nullOffset <= 0)
            {
                break;
            }

            if (!buffer.Slice(start, nullOffset).IsWhiteSpace())
            {
                count++;
            }

            start += nullOffset + 1;
        }

        return count;
    }

    private static bool TryProbeSystemLibrary(string systemDir, string dllFileName)
    {
        string fullPath = Path.Combine(systemDir, dllFileName);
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
}
