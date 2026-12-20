using System.Runtime.InteropServices;
using Sandvisor.Core.Diagnostics;
using Sandvisor.Core.Interop;

namespace Sandvisor.Tests.Helpers;

internal sealed class FakeHostPrerequisiteProbe : IHostPrerequisiteProbe
{
    public bool IsWindows { get; set; } = true;

    public bool Is64BitOperatingSystem { get; set; } = true;

    public Architecture OsArchitecture { get; set; } = Architecture.X64;

    public int OsBuildNumber { get; set; } = 26100;

    public Version OsVersion => new(10, 0, OsBuildNumber, 0);

    public bool IsX86BaseSupported { get; set; } = true;

    public string? EditionId { get; set; } = "Professional";

    public string? ProductName { get; set; } = "Windows 10 Pro";

    public bool IsProcessorVirtualizationFirmwareEnabled { get; set; } = true;

    public bool IsSlatSupported { get; set; } = true;

    public bool CpuHypervisorPresent { get; set; } = true;

    public bool IsRootHypervisorActive { get; set; } = true;

    public HashSet<string> PresentSystemLibraries { get; } = new(StringComparer.OrdinalIgnoreCase)
    {
        "computecore.dll",
        "computenetwork.dll",
        "virtdisk.dll",
        "mstscax.dll",
    };

    public HashSet<string> PresentSystemFiles { get; } = new(StringComparer.OrdinalIgnoreCase)
    {
        "vmwp.exe",
        "mstscax.dll",
        "dism.exe",
        "diskpart.exe",
        "bcdedit.exe",
        "fwpuclnt.dll",
    };

    public Dictionary<string, uint> ServiceStates { get; } = new(StringComparer.OrdinalIgnoreCase)
    {
        ["vid"] = Advapi32ServiceConfig.ServiceRunning,
        ["hvsocketcontrol"] = Advapi32ServiceConfig.ServiceRunning,
        ["BFE"] = Advapi32ServiceConfig.ServiceRunning,
        ["SharedAccess"] = Advapi32ServiceConfig.ServiceRunning,
    };

    public Dictionary<string, uint> ServiceStartTypes { get; } = new(StringComparer.OrdinalIgnoreCase)
    {
        ["vmcompute"] = Advapi32ServiceConfig.ServiceDemandStart,
        ["hns"] = Advapi32ServiceConfig.ServiceDemandStart,
        ["BFE"] = Advapi32ServiceConfig.ServiceAutoStart,
        ["SharedAccess"] = Advapi32ServiceConfig.ServiceDemandStart,
    };

    public ulong AvailableDiskBytes { get; set; } = 100UL * 1024 * 1024 * 1024;

    public string DriveLabel { get; set; } = "C:";

    public bool DiskQuerySucceeds { get; set; } = true;

    public ulong TotalMemoryBytes { get; set; } = 16UL * 1024 * 1024 * 1024;

    public bool MemoryQuerySucceeds { get; set; } = true;

    public int PartitionableGpuCount { get; set; } = 1;

    public bool VirtualMachinePlatformEnablePending { get; set; }

    public long TickCount64 { get; set; } = 3_600_000;

    public DateTimeOffset UtcNow { get; set; } = new(2026, 6, 1, 12, 0, 0, TimeSpan.Zero);

    public static FakeHostPrerequisiteProbe CreateReady() => new();

    public static FakeHostPrerequisiteProbe CreateWin11HomeNoVmp()
    {
        var probe = new FakeHostPrerequisiteProbe
        {
            EditionId = "CoreCountrySpecific",
            ProductName = "Windows 10 Home China",
            OsBuildNumber = 26100,
            IsProcessorVirtualizationFirmwareEnabled = true,
            IsSlatSupported = true,
            CpuHypervisorPresent = false,
            IsRootHypervisorActive = false,
        };
        probe.PresentSystemLibraries.Remove("computecore.dll");
        probe.PresentSystemLibraries.Remove("computenetwork.dll");
        probe.PresentSystemFiles.Remove("vmwp.exe");
        probe.ServiceStates.Remove("vid");
        probe.ServiceStates.Remove("hvsocketcontrol");
        probe.ServiceStartTypes.Remove("vmcompute");
        probe.ServiceStartTypes.Remove("hns");
        return probe;
    }

    public static FakeHostPrerequisiteProbe CreateWin11ServicesDisabled()
    {
        var probe = new FakeHostPrerequisiteProbe();
        probe.ServiceStartTypes["vmcompute"] = Advapi32ServiceConfig.ServiceDisabled;
        probe.ServiceStartTypes["hns"] = Advapi32ServiceConfig.ServiceDisabled;
        return probe;
    }

    public static FakeHostPrerequisiteProbe CreateBiosDisabled()
    {
        var probe = CreateWin11HomeNoVmp();
        probe.IsProcessorVirtualizationFirmwareEnabled = false;
        probe.CpuHypervisorPresent = false;
        probe.IsRootHypervisorActive = false;
        return probe;
    }

    public static FakeHostPrerequisiteProbe CreateNestedUnavailable()
    {
        var probe = CreateWin11HomeNoVmp();
        probe.IsProcessorVirtualizationFirmwareEnabled = false;
        probe.CpuHypervisorPresent = true;
        probe.IsRootHypervisorActive = false;
        return probe;
    }

    public static FakeHostPrerequisiteProbe CreateWin10(int build = 19045)
    {
        var probe = CreateWin11HomeNoVmp();
        probe.OsBuildNumber = build;
        probe.EditionId = "Professional";
        probe.ProductName = "Windows 10 Pro";
        return probe;
    }

    public static FakeHostPrerequisiteProbe CreateArm64()
    {
        var probe = CreateReady();
        probe.OsArchitecture = Architecture.Arm64;
        probe.IsX86BaseSupported = false;
        return probe;
    }

    public static FakeHostPrerequisiteProbe CreateLowInstallDisk()
    {
        var probe = CreateReady();
        probe.AvailableDiskBytes = 128UL * 1024 * 1024;
        return probe;
    }

    public (string? EditionId, string? ProductName) ReadWindowsEditionInfo() => (EditionId, ProductName);

    public (int Eax, int Ebx, int Ecx, int Edx) CpuId(int functionId, int subFunctionId)
    {
        if (functionId == 0x00000001)
        {
            int ecx = CpuHypervisorPresent ? unchecked((int)0x8000_0000u) : 0;
            return (0, 0, ecx, 0);
        }

        if (functionId == unchecked((int)0x40000000) && IsRootHypervisorActive)
        {
            return (0x40000006, 0x7263694D, 0x666F736F, 0x76482074);
        }

        if (functionId == unchecked((int)0x40000001) && IsRootHypervisorActive)
        {
            return (0x31237648, 0, 0, 0);
        }

        if (functionId == unchecked((int)0x40000003) && IsRootHypervisorActive)
        {
            return (0, 1, 0, 0);
        }

        return (0, 0, 0, 0);
    }

    public bool IsProcessorFeaturePresent(uint processorFeature)
    {
        return processorFeature switch
        {
            21 => IsProcessorVirtualizationFirmwareEnabled,
            20 => IsSlatSupported,
            _ => false,
        };
    }

    public bool TryQueryServiceStatus(string serviceName, out uint currentState)
    {
        return ServiceStates.TryGetValue(serviceName, out currentState);
    }

    public bool TryQueryServiceStartType(string serviceName, out uint startType)
    {
        return ServiceStartTypes.TryGetValue(serviceName, out startType);
    }

    public bool TryProbeSystemLibrary(string dllFileName) => PresentSystemLibraries.Contains(dllFileName);

    public bool SystemFileExists(string fileName) => PresentSystemFiles.Contains(fileName);

    public bool TryGetDiskFreeSpace(string targetPath, out ulong freeBytes, out string driveLabel)
    {
        if (!DiskQuerySucceeds)
        {
            freeBytes = 0;
            driveLabel = string.Empty;
            return false;
        }

        freeBytes = AvailableDiskBytes;
        driveLabel = DriveLabel;
        return true;
    }

    public bool TryGetTotalPhysicalMemoryBytes(out ulong totalBytes)
    {
        if (!MemoryQuerySucceeds)
        {
            totalBytes = 0;
            return false;
        }

        totalBytes = TotalMemoryBytes;
        return true;
    }

    public int CountPartitionableGpuInterfaces() => PartitionableGpuCount;

    public bool IsVirtualMachinePlatformEnablePending() => VirtualMachinePlatformEnablePending;

    public long GetTickCount64() => TickCount64;

    public DateTimeOffset GetUtcNow() => UtcNow;
}
