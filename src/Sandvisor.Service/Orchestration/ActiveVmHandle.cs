using Sandvisor.Core.Interop;
using Sandvisor.Core.Models;
using Sandvisor.Core.Networking;

namespace Sandvisor.Service.Orchestration;

public sealed class ActiveVmHandle
{
    private string _templateName;
    private string? _primedByUserSid;

    public ActiveVmHandle(
        string computeSystemId,
        Guid runtimeVmId,
        SafeHcsSystemHandle systemHandle,
        string templateId,
        string templateName,
        string baseImageId,
        string guestUsername,
        string protectedPasswordBase64,
        string ephemeralVhdxPath,
        string vmgsPath,
        HcnEndpointAllocation? networkEndpoint,
        NetworkIsolationMode networkMode,
        HcsPlan9Share? seedPlan9Share,
        DateTimeOffset bootedAtUtc,
        bool guestAgentReady,
        string? templateVhdxPath = null,
        GpuMode gpuMode = GpuMode.Disabled,
        bool hasGpuPv = false,
        int processorCount = 4,
        int memoryLimitMb = 4096,
        bool vpnTunnelPrewarmed = false,
        string? gpuDriverCacheHash = null,
        string? gpuDriverDiffVhdxPath = null,
        IReadOnlyList<HostGpuDeviceInfo>? targetHostGpus = null,
        byte[]? guestSessionKey = null,
        string? guestAgentInstanceId = null,
        bool guestAgentUpToDate = false,
        bool? configuredClipboardRestricted = null,
        bool? configuredWindowsSecurityDisabled = null,
        bool? configuredWindowsSecurityTamperProtectionActive = null,
        string? guestUserProfilePath = null,
        string? primedByUserSid = null,
        IReadOnlyList<string>? guestInstalledLanguages = null,
        string? guestDefaultKeyboardLayout = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(computeSystemId);
        ArgumentNullException.ThrowIfNull(systemHandle);
        ArgumentException.ThrowIfNullOrWhiteSpace(templateId);
        ArgumentException.ThrowIfNullOrWhiteSpace(templateName);
        ArgumentException.ThrowIfNullOrWhiteSpace(baseImageId);
        ArgumentException.ThrowIfNullOrWhiteSpace(guestUsername);
        ArgumentException.ThrowIfNullOrWhiteSpace(ephemeralVhdxPath);
        ArgumentException.ThrowIfNullOrWhiteSpace(vmgsPath);

        ComputeSystemId = computeSystemId;
        RuntimeVmId = runtimeVmId;
        SystemHandle = systemHandle;
        TemplateId = templateId;
        _templateName = templateName;
        TemplateVhdxPath = templateVhdxPath ?? string.Empty;
        BaseImageId = baseImageId;
        GuestUsername = guestUsername;
        ProtectedPasswordBase64 = protectedPasswordBase64 ?? string.Empty;
        EphemeralVhdxPath = ephemeralVhdxPath;
        VmgsPath = vmgsPath;
        NetworkEndpoint = networkEndpoint;
        NetworkMode = networkMode;
        SeedPlan9Share = seedPlan9Share;
        BootedAtUtc = bootedAtUtc;
        GuestAgentReady = guestAgentReady;
        GpuMode = gpuMode;
        HasGpuPv = hasGpuPv;
        ProcessorCount = processorCount;
        MemoryLimitMb = memoryLimitMb;
        VpnTunnelPrewarmed = vpnTunnelPrewarmed;
        GpuDriverCacheHash = gpuDriverCacheHash;
        GpuDriverDiffVhdxPath = gpuDriverDiffVhdxPath;
        TargetHostGpus = targetHostGpus is { Count: > 0 } ? [.. targetHostGpus] : [];
        GuestSessionKey = guestSessionKey;
        GuestAgentInstanceId = string.IsNullOrWhiteSpace(guestAgentInstanceId) ? null : guestAgentInstanceId.Trim();
        GuestAgentUpToDate = guestAgentUpToDate;
        ConfiguredClipboardRestricted = configuredClipboardRestricted;
        ConfiguredWindowsSecurityDisabled = configuredWindowsSecurityDisabled;
        ConfiguredWindowsSecurityTamperProtectionActive = configuredWindowsSecurityTamperProtectionActive;
        GuestUserProfilePath = string.IsNullOrWhiteSpace(guestUserProfilePath) ? null : guestUserProfilePath.Trim();
        _primedByUserSid = string.IsNullOrWhiteSpace(primedByUserSid) ? null : primedByUserSid.Trim();
        GuestInstalledLanguages = guestInstalledLanguages is { Count: > 0 } ? [.. guestInstalledLanguages] : null;
        GuestDefaultKeyboardLayout = string.IsNullOrWhiteSpace(guestDefaultKeyboardLayout)
            ? null
            : guestDefaultKeyboardLayout.Trim();
    }

    public string ComputeSystemId { get; }

    public Guid RuntimeVmId { get; }

    public SafeHcsSystemHandle SystemHandle { get; }

    public string TemplateId { get; }

    public string TemplateName
    {
        get => Volatile.Read(ref _templateName);
        internal set
        {
            ArgumentException.ThrowIfNullOrWhiteSpace(value);
            Volatile.Write(ref _templateName, value.Trim());
        }
    }

    public string TemplateVhdxPath { get; }

    public string BaseImageId { get; }

    public string GuestUsername { get; }

    public string ProtectedPasswordBase64 { get; }

    public string EphemeralVhdxPath { get; }

    public string VmgsPath { get; }

    public HcnEndpointAllocation? NetworkEndpoint { get; }

    public NetworkIsolationMode NetworkMode { get; }

    public HcsPlan9Share? SeedPlan9Share { get; }

    public DateTimeOffset BootedAtUtc { get; }

    public bool GuestAgentReady { get; }

    public GpuMode GpuMode { get; }

    public bool HasGpuPv { get; }

    public int ProcessorCount { get; }

    public int MemoryLimitMb { get; }

    public bool VpnTunnelPrewarmed { get; }

    public string? GpuDriverCacheHash { get; }

    public string? GpuDriverDiffVhdxPath { get; }

    public IReadOnlyList<HostGpuDeviceInfo> TargetHostGpus { get; }

    public byte[]? GuestSessionKey { get; }

    public string? GuestAgentInstanceId { get; }

    public bool GuestAgentUpToDate { get; }

    public bool? ConfiguredClipboardRestricted { get; }

    public bool? ConfiguredWindowsSecurityDisabled { get; }

    public bool? ConfiguredWindowsSecurityTamperProtectionActive { get; }

    public string? GuestUserProfilePath { get; }

    public IReadOnlyList<string>? GuestInstalledLanguages { get; }

    public string? GuestDefaultKeyboardLayout { get; }

    public string? PrimedByUserSid
    {
        get => Volatile.Read(ref _primedByUserSid);
        internal set => Volatile.Write(ref _primedByUserSid, string.IsNullOrWhiteSpace(value) ? null : value.Trim());
    }
}
