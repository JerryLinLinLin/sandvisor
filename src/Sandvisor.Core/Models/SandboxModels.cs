using System.Globalization;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace Sandvisor.Core.Models;

public sealed class ResilientJsonStringEnumConverter<TEnum> : JsonConverter<TEnum>
    where TEnum : struct, Enum
{
    public override TEnum Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options)
    {
        if (reader.TokenType == JsonTokenType.String)
        {
            string? raw = reader.GetString();
            if (!string.IsNullOrWhiteSpace(raw)
                && Enum.TryParse<TEnum>(raw.Trim(), ignoreCase: true, out TEnum parsed)
                && Enum.IsDefined(parsed))
            {
                return parsed;
            }

            return default;
        }

        if (reader.TokenType == JsonTokenType.Number)
        {
            if (reader.TryGetInt64(out long numericValue)
                && Enum.TryParse<TEnum>(numericValue.ToString(CultureInfo.InvariantCulture), out TEnum parsed)
                && Enum.IsDefined(parsed))
            {
                return parsed;
            }

            return default;
        }

        if (reader.TokenType is JsonTokenType.StartObject or JsonTokenType.StartArray)
        {
            reader.Skip();
        }

        return default;
    }

    public override void Write(Utf8JsonWriter writer, TEnum value, JsonSerializerOptions options)
    {
        string? name = Enum.GetName(value);
        writer.WriteStringValue(name ?? value.ToString());
    }
}

[JsonConverter(typeof(ResilientJsonStringEnumConverter<LifecycleMode>))]
public enum LifecycleMode
{
    Ephemeral = 0,
    Persistent = 1,
}

[JsonConverter(typeof(ResilientJsonStringEnumConverter<NetworkIsolationMode>))]
public enum NetworkIsolationMode
{
    AirGapped = 0,
    InternetOnly = 1,
    StandardNat = 2,
    Transparent = 3,
    VpnTunnel = 4,
}

[JsonConverter(typeof(ResilientJsonStringEnumConverter<HostProxyMode>))]
public enum HostProxyMode
{
    System = 0,
    Custom = 1,
    Direct = 2,
}

[JsonConverter(typeof(ResilientJsonStringEnumConverter<ClipboardMode>))]
public enum ClipboardMode
{
    Disabled = 0,
    HostToGuestOnly = 1,
    Bidirectional = 2,
}

[JsonConverter(typeof(ResilientJsonStringEnumConverter<GpuMode>))]
public enum GpuMode
{
    Disabled = 0,
    Default = 1,
    SpecificDevice = 2,

    // Retained solely for tolerant SchemaVersion < 4 state.json deserialization and forward migration to Default.
    MirrorAll = 3,
}

[JsonConverter(typeof(ResilientJsonStringEnumConverter<GuestAgentHealth>))]
public enum GuestAgentHealth
{
    Healthy = 0,
    Unresponsive = 1,
    Tampered = 2,
}

[JsonConverter(typeof(ResilientJsonStringEnumConverter<SandboxInstanceState>))]
public enum SandboxInstanceState
{
    Stopped = 0,
    WarmStandby = 1,
    Starting = 2,
    Running = 3,
    Draining = 4,
    SavedState = 5,
    Maintenance = 6,
    Faulted = 7,
    Restarting = 8,
}

[JsonConverter(typeof(ResilientJsonStringEnumConverter<ActivityCategory>))]
public enum ActivityCategory
{
    System = 0,
    Sandbox = 1,
    Template = 2,
    Image = 3,
    Network = 4,
    Standby = 5,
}

[JsonConverter(typeof(ResilientJsonStringEnumConverter<ActivitySeverity>))]
public enum ActivitySeverity
{
    Info = 0,
    InProgress = 1,
    Success = 2,
    Warning = 3,
    Error = 4,
}

[JsonConverter(typeof(ResilientJsonStringEnumConverter<ActivityFilterMode>))]
public enum ActivityFilterMode
{
    All = 0,
    InProgress = 1,
    Issues = 2,
}

public sealed record ActivityLogEntry(
    long Id,
    DateTimeOffset TimestampUtc,
    ActivityCategory Category,
    ActivitySeverity Severity,
    string Title,
    string? Detail = null,
    string? TargetId = null,
    bool IsInProgress = false,
    string? TitleKey = null,
    IReadOnlyList<string>? TitleArgs = null,
    string? DetailKey = null,
    IReadOnlyList<string>? DetailArgs = null,
    string? DiagnosticTrace = null,
    string? OwnerSid = null);

public sealed record BuildStepProgress(
    string StepKey,
    string Label,
    IReadOnlyList<string>? Args = null);

[JsonConverter(typeof(ResilientJsonStringEnumConverter<DropTargetKind>))]
public enum DropTargetKind
{
    PortableExecutable = 0,
    Installer = 1,
    DocumentOrScript = 2,
    Folder = 3,
    HostInstalledExecutable = 4,
}

[JsonConverter(typeof(ResilientJsonStringEnumConverter<FileDeliveryMode>))]
public enum FileDeliveryMode
{
    Auto = 0,
    Copy = 1,
    MapReadOnly = 2,
    MapReadWrite = 3,
}

public sealed record TargetDeliveryEntry(
    string HostPath,
    FileDeliveryMode DeliveryMode);

public sealed record SessionMountInfo(
    string ShareId,
    string HostPath,
    string GuestMountPath,
    bool ReadOnly,
    bool IsFile,
    DateTimeOffset MountedAtUtc);

public sealed record CopyProgressInfo(
    string OperationId,
    string SandboxId,
    string TargetName,
    int FilesCompleted,
    int TotalFiles,
    long BytesCopied,
    long TotalBytes,
    bool IsCompleted = false,
    bool IsCanceled = false,
    string? ErrorMessage = null);

public sealed record SharedFolderRule(
    string Id,
    string HostPath,
    string GuestMountPath,
    bool ReadOnly,
    bool UseSingleCopy = false,
    bool IsFile = false);

public sealed record NetworkWhitelistRule(
    string Id,
    string Description,
    string RemoteAddressPrefix,
    string Protocol,
    string RemotePorts);

public sealed record PortMappingRule(
    string Protocol,
    ushort InternalPort,
    ushort ExternalPort);

public sealed record NetworkProfileConfig(
    NetworkIsolationMode Mode,
    string? ExternalAdapterName = null,
    IReadOnlyList<NetworkWhitelistRule>? WhitelistRules = null,
    IReadOnlyList<PortMappingRule>? PortMappings = null,
    string? VpnAdapterId = null,
    string? VpnAdapterName = null);

public sealed record HostVpnAdapterInfo(
    string Id,
    string Name,
    string Description,
    bool IsUp,
    bool IsLikelyVpn,
    bool HasDefaultRoute,
    string? Ipv4Address = null,
    string? Ipv6Address = null);

public sealed record GpuSettings(
    GpuMode Mode,
    string? DeviceInterfacePath = null);

public sealed record DeviceRedirectionSettings(
    ClipboardMode Clipboard = ClipboardMode.Disabled,
    bool RedirectAudioOutput = true,
    bool RedirectMicrophone = false,
    bool RedirectPrinters = false,
    bool RedirectComPorts = false);

public sealed record ResourceQuotaSettings(
    int ProcessorCount = 4,
    int MemoryLimitMb = 4096,
    bool AllowMemoryOvercommit = true,
    bool EnableColdDiscardHint = true);

public sealed record BaseImageRecord(
    string Id,
    string Name,
    string EditionName,
    string VhdxPath,
    long VirtualSizeBytes,
    long FileSizeBytes,
    string GuestUsername,
    string ProtectedPasswordBase64,
    DateTimeOffset CreatedAtUtc,
    string? GuestAgentExecutablePath = null,
    string? GuestAgentServiceName = null,
    int GuestEnvironmentVersion = GuestEnvironmentCompatibility.LegacyBaseImageFormatVersion,
    string? GuestRailTrackerPipeName = null,
    string? GuestEtwSessionName = null,
    string? GuestVpnDirectory = null,
    string? GuestVpnTunnelExecutablePath = null,
    string? GuestVpnAdapterName = null,
    string? GuestWinFspInstallDirectory = null,
    string? GuestComputerName = null,
    string? Architecture = null,
    string? ImageLanguage = null);

/// <summary>
/// A software template. <c>SoftwareDiskSnapshot</c> lists the software names read from the disk when it was last
/// locked and stays inside the service. <c>NeedsSoftwareCheck</c> is true from the moment the editor desktop opens
/// until a disk check succeeds, so a locked template that still has it set could not be checked for new software.
/// </summary>
public sealed record SoftwareTemplateRecord(
    string Id,
    string Name,
    string Description,
    string BaseImageId,
    string VhdxPath,
    IReadOnlyList<string> InstalledSoftware,
    bool IsSealedReadOnly,
    DateTimeOffset CreatedAtUtc,
    DateTimeOffset UpdatedAtUtc,
    int TemplateEnvironmentVersion = GuestEnvironmentCompatibility.LegacyTemplateEnvironmentVersion,
    string? GuestUsername = null,
    string? ProtectedPasswordBase64 = null,
    string? GuestAgentExecutablePath = null,
    string? GuestAgentServiceName = null,
    string? GuestRailTrackerPipeName = null,
    string? GuestEtwSessionName = null,
    string? GuestVpnDirectory = null,
    string? GuestVpnTunnelExecutablePath = null,
    string? GuestVpnAdapterName = null,
    string? GuestWinFspInstallDirectory = null,
    string? GuestComputerName = null,
    long? FileSizeBytes = null,
    IReadOnlyList<TemplateSoftwareEntry>? SoftwareInventory = null,
    DateTimeOffset? SoftwareInventoryScannedAtUtc = null,
    IReadOnlyList<string>? SoftwareDiskSnapshot = null,
    bool? NeedsSoftwareCheck = null);

public sealed record SnapshotRecord(
    string Id,
    string Name,
    string FrozenVhdxPath,
    DateTimeOffset CreatedAtUtc,
    long? FileSizeBytes = null);

public sealed record SandboxProfile(
    string Id,
    string Name,
    string TemplateId,
    LifecycleMode LifecycleMode,
    string ActiveVhdxPath,
    string? SavedStateFilePath,
    ResourceQuotaSettings Resources,
    GpuSettings Gpu,
    NetworkProfileConfig Network,
    DeviceRedirectionSettings Redirection,
    IReadOnlyList<SharedFolderRule> SharedFolders,
    IReadOnlyList<SnapshotRecord> Snapshots,
    string BorderAccentHex,
    bool PinnedOnHome,
    DateTimeOffset CreatedAtUtc,
    DateTimeOffset LastUsedAtUtc,
    bool? EnableBehaviorMonitoring = null,
    string? OwnerSid = null,
    long? FileSizeBytes = null,
    string? LaunchTargetPath = null,
    bool? LaunchTargetIsDirectory = null,
    bool? EnableApiHooking = null,
    string? HookStagingDirectory = null,
    string? LaunchedAppId = null,
    long? SavedStateFileSizeBytes = null);

public sealed record GuestLaunchDescriptor(
    string? ExecutablePath = null,
    string? FilePath = null,
    string? WorkingDirectory = null,
    string? Arguments = null);

public sealed record RunningSandboxInfo(
    string SandboxId,
    string ComputeSystemId,
    string Name,
    LifecycleMode LifecycleMode,
    SandboxInstanceState State,
    int ActiveWindowCount,
    int ActiveProcessCount,
    int LocalRdpTunnelPort,
    string BorderAccentHex,
    string? GuestUsername,
    string? ProtectedPasswordBase64,
    DateTimeOffset StartedAtUtc,
    GuestLaunchDescriptor? LaunchCommand = null,
    bool UseFullDesktopRdp = false,
    NetworkIsolationMode NetworkMode = NetworkIsolationMode.InternetOnly,
    string? MaintenanceTemplateId = null,
    string? TemplateId = null,
    bool CanSaveState = false,
    string? GuestAgentExecutablePath = null,
    bool HasPlan9Device = false,
    bool IsTelemetryEnabled = true,
    NetworkProfileConfig? EffectiveNetwork = null,
    IReadOnlyList<SharedFolderRule>? ActiveSharedFolders = null,
    string? GuestRailTrackerPipeName = null,
    GuestAgentHealth AgentHealth = GuestAgentHealth.Healthy,
    bool HasGpuPv = false,
    bool HasPendingHardwareRestart = false,
    IReadOnlyList<SessionMountInfo>? ActiveSessionMounts = null,
    string? GuestUserProfilePath = null,
    IReadOnlyList<string>? CopiedGuestPaths = null,
    int ActiveExecCount = 0,
    DeviceRedirectionSettings? EffectiveRedirection = null,
    string? LaunchTargetPath = null,
    bool? LaunchTargetIsDirectory = null,
    bool IsApiHookingEnabled = false,
    bool IsForensicHoldActive = false,
    bool IsOsShutdownPending = false,
    IReadOnlyList<string>? GuestInstalledLanguages = null,
    string? GuestDefaultKeyboardLayout = null,
    string? FocusGateSectionName = null,
    string? LaunchedAppId = null,
    IReadOnlyList<string>? ActiveAppIds = null)
{
    [JsonIgnore]
    public bool IsTemplateMaintenance =>
        State == SandboxInstanceState.Maintenance
        || UseFullDesktopRdp
        || !string.IsNullOrWhiteSpace(MaintenanceTemplateId)
        || SandboxId.StartsWith("maint-", StringComparison.OrdinalIgnoreCase);
}

public sealed record WarmStandbyStatus(
    bool Enabled,
    bool Ready,
    string? TemplateId,
    string? TemplateName,
    string? ComputeSystemId,
    int EstimatedMemoryMb,
    bool IsPreparing = false,
    string? LastError = null);

public sealed record HostGpuDeviceInfo(
    string Name,
    string DeviceInterfacePath,
    string? DriverStoreFolderPath,
    string? DeviceInstanceId = null,
    IReadOnlyList<string>? DriverStoreFolderPaths = null);

public sealed record IsoEditionInfo(
    int ImageIndex,
    string ImageName,
    long ImageSizeBytes,
    bool IsSupportedForRail);

public sealed record SandvisorGlobalSettings(
    string DataRootPath,
    bool EnableWarmStandby = true,
    string? DefaultTemplateId = null,
    LifecycleMode DefaultLifecycleMode = LifecycleMode.Ephemeral,
    NetworkIsolationMode DefaultNetworkMode = NetworkIsolationMode.InternetOnly,
    string DefaultBorderAccentHex = "#0066CC",
    bool ModernContextMenuInstalled = true,
    int ProcessExitGracePeriodSeconds = 30,
    string UiLanguage = "auto",
    string UiTheme = "system",
    int DefaultProcessorCount = 4,
    int DefaultMemoryLimitMb = 4096,
    GpuMode DefaultGpuMode = GpuMode.Disabled,
    ClipboardMode DefaultClipboardMode = ClipboardMode.Disabled,
    bool OnboardingCompleted = false,
    string DefaultDropLocation = "desktop",
    NetworkProfileConfig? DefaultCustomNetworkProfile = null,
    string ToastPosition = "bottom-right",
    string LogLevel = "standard",
    bool EnableAnimations = true,
    int TemplateProcessorCount = 4,
    int TemplateMemoryLimitMb = 4096,
    NetworkIsolationMode TemplateNetworkMode = NetworkIsolationMode.InternetOnly,
    ClipboardMode TemplateClipboardMode = ClipboardMode.Bidirectional,
    bool EnableBehaviorMonitoring = true,
    int MaxTelemetryStorageMb = 1024,
    NetworkProfileConfig? TemplateCustomNetworkProfile = null,
    string HomeTargetMode = "new",
    string? HomeSelectedSandboxId = null,
    bool EnableSidebarMica = true,
    FileDeliveryMode HomeFileDeliveryMode = FileDeliveryMode.Auto,
    int MaxActivityStorageMb = 1024,
    bool EnableApiHooking = false,
    bool DefaultDisableWindowsSecurity = true,
    bool TemplateTrimBackgroundServices = true,
    bool TemplateDisableSmartAppControl = true,
    int MaxRetainedEphemeralTelemetryCount = 50,
    bool KeepSandboxWindowsInBackground = false,
    HostProxyMode HostProxyMode = HostProxyMode.System,
    string? HostCustomProxyUrl = null,
    bool AllowPrivateLanHostProxy = false,
    string TemplateGuestUsername = SandvisorConstants.DefaultGuestUsername,
    AppDefaultSettings? AppDefaults = null)
{
    [JsonIgnore]
    public AppDefaultSettings EffectiveAppDefaults => AppDefaults ?? AppDefaultSettings.Factory;

    /// <summary>
    /// Returns the default network with its saved rules and adapter when they belong to the selected mode.
    /// </summary>
    public NetworkProfileConfig ResolveDefaultNetworkProfile() =>
        DefaultCustomNetworkProfile is { } custom && custom.Mode == DefaultNetworkMode
            ? custom
            : new NetworkProfileConfig(DefaultNetworkMode);

    /// <summary>
    /// Returns the settings for new sandboxes that are started for an app. The sandbox defaults for network, clipboard,
    /// GPU, and border are replaced when the user set separate values for apps.
    /// </summary>
    public SandvisorGlobalSettings WithAppIsolationApplied() =>
        EffectiveAppDefaults is { UseSeparateIsolation: true, Isolation: { } isolation }
            ? this with
            {
                DefaultNetworkMode = isolation.NetworkMode,
                DefaultCustomNetworkProfile = isolation.CustomNetworkProfile,
                DefaultClipboardMode = isolation.ClipboardMode,
                DefaultGpuMode = isolation.GpuMode,
                DefaultBorderAccentHex = isolation.BorderAccentHex,
            }
            : this;

    /// <summary>
    /// Turns on separate isolation for apps. Without earlier values it starts from the sandbox defaults, so turning it
    /// on changes nothing by itself.
    /// </summary>
    public SandvisorGlobalSettings WithSeparateAppIsolation()
    {
        AppDefaultSettings defaults = EffectiveAppDefaults;
        return this with
        {
            AppDefaults = defaults with
            {
                UseSeparateIsolation = true,
                Isolation = defaults.Isolation ?? new AppIsolationDefaults(
                    DefaultNetworkMode,
                    DefaultCustomNetworkProfile,
                    DefaultClipboardMode,
                    DefaultGpuMode,
                    DefaultBorderAccentHex),
            },
        };
    }
}

public sealed record UserSettingsOverride(
    string? DefaultTemplateId = null,
    bool? ClearDefaultTemplateId = null,
    LifecycleMode? DefaultLifecycleMode = null,
    NetworkIsolationMode? DefaultNetworkMode = null,
    string? DefaultBorderAccentHex = null,
    bool? ModernContextMenuInstalled = null,
    int? ProcessExitGracePeriodSeconds = null,
    string? UiLanguage = null,
    string? UiTheme = null,
    int? DefaultProcessorCount = null,
    int? DefaultMemoryLimitMb = null,
    GpuMode? DefaultGpuMode = null,
    ClipboardMode? DefaultClipboardMode = null,
    bool? OnboardingCompleted = null,
    string? DefaultDropLocation = null,
    NetworkProfileConfig? DefaultCustomNetworkProfile = null,
    bool? ClearDefaultCustomNetworkProfile = null,
    string? ToastPosition = null,
    bool? EnableAnimations = null,
    string? HomeTargetMode = null,
    string? HomeSelectedSandboxId = null,
    bool? EnableSidebarMica = null,
    FileDeliveryMode? HomeFileDeliveryMode = null,
    bool? DefaultDisableWindowsSecurity = null,
    bool? KeepSandboxWindowsInBackground = null,
    HostProxyMode? HostProxyMode = null,
    string? HostCustomProxyUrl = null,
    bool? AllowPrivateLanHostProxy = null,
    AppDefaultSettings? AppDefaults = null)
{
    public bool IsEmpty() =>
        DefaultTemplateId is null
        && ClearDefaultTemplateId != true
        && DefaultLifecycleMode is null
        && DefaultNetworkMode is null
        && DefaultBorderAccentHex is null
        && ModernContextMenuInstalled is null
        && ProcessExitGracePeriodSeconds is null
        && UiLanguage is null
        && UiTheme is null
        && DefaultProcessorCount is null
        && DefaultMemoryLimitMb is null
        && DefaultGpuMode is null
        && DefaultClipboardMode is null
        && OnboardingCompleted is null
        && DefaultDropLocation is null
        && DefaultCustomNetworkProfile is null
        && ClearDefaultCustomNetworkProfile != true
        && ToastPosition is null
        && EnableAnimations is null
        && HomeTargetMode is null
        && HomeSelectedSandboxId is null
        && EnableSidebarMica is null
        && HomeFileDeliveryMode is null
        && DefaultDisableWindowsSecurity is null
        && KeepSandboxWindowsInBackground is null
        && HostProxyMode is null
        && HostCustomProxyUrl is null
        && AllowPrivateLanHostProxy != true
        && AppDefaults is null;
}

public sealed record SandvisorStateDocument(
    int SchemaVersion,
    SandvisorGlobalSettings Settings,
    IReadOnlyList<BaseImageRecord> BaseImages,
    IReadOnlyList<SoftwareTemplateRecord> Templates,
    IReadOnlyList<SandboxProfile> Sandboxes,
    Dictionary<string, UserSettingsOverride>? UserSettings = null,
    IReadOnlyList<SandboxAppEntry>? Apps = null)
{
    public bool TryGetUserSettingsOverride(string? userSid, out UserSettingsOverride? userOverride)
    {
        userOverride = null;
        if (string.IsNullOrWhiteSpace(userSid) || UserSettings is null || UserSettings.Count == 0)
        {
            return false;
        }

        string trimmedSid = userSid.Trim();
        if (UserSettings.TryGetValue(trimmedSid, out UserSettingsOverride? exact) && exact is not null)
        {
            userOverride = exact;
            return true;
        }

        foreach (KeyValuePair<string, UserSettingsOverride> pair in UserSettings)
        {
            if (string.Equals(pair.Key, trimmedSid, StringComparison.OrdinalIgnoreCase) && pair.Value is not null)
            {
                userOverride = pair.Value;
                return true;
            }
        }

        return false;
    }

    public SandvisorGlobalSettings GetEffectiveSettingsForUser(string? userSid)
    {
        if (!TryGetUserSettingsOverride(userSid, out UserSettingsOverride? ov) || ov is null)
        {
            return Settings;
        }

        string? effectiveDefaultTemplateId = ov.ClearDefaultTemplateId == true
            ? null
            : ov.DefaultTemplateId ?? Settings.DefaultTemplateId;
        NetworkProfileConfig? effectiveDefaultCustomNetwork = ov.ClearDefaultCustomNetworkProfile == true
            ? null
            : ov.DefaultCustomNetworkProfile ?? Settings.DefaultCustomNetworkProfile;

        return Settings with
        {
            DefaultTemplateId = effectiveDefaultTemplateId,
            DefaultLifecycleMode = ov.DefaultLifecycleMode ?? Settings.DefaultLifecycleMode,
            DefaultNetworkMode = ov.DefaultNetworkMode ?? Settings.DefaultNetworkMode,
            DefaultBorderAccentHex = ov.DefaultBorderAccentHex ?? Settings.DefaultBorderAccentHex,
            ModernContextMenuInstalled = ov.ModernContextMenuInstalled ?? Settings.ModernContextMenuInstalled,
            ProcessExitGracePeriodSeconds = ov.ProcessExitGracePeriodSeconds ?? Settings.ProcessExitGracePeriodSeconds,
            UiLanguage = ov.UiLanguage ?? Settings.UiLanguage,
            UiTheme = ov.UiTheme ?? Settings.UiTheme,
            DefaultProcessorCount = ov.DefaultProcessorCount ?? Settings.DefaultProcessorCount,
            DefaultMemoryLimitMb = ov.DefaultMemoryLimitMb ?? Settings.DefaultMemoryLimitMb,
            DefaultGpuMode = ov.DefaultGpuMode ?? Settings.DefaultGpuMode,
            DefaultClipboardMode = ov.DefaultClipboardMode ?? Settings.DefaultClipboardMode,
            OnboardingCompleted = ov.OnboardingCompleted ?? Settings.OnboardingCompleted,
            DefaultDropLocation = ov.DefaultDropLocation ?? Settings.DefaultDropLocation,
            DefaultCustomNetworkProfile = effectiveDefaultCustomNetwork,
            ToastPosition = ov.ToastPosition ?? Settings.ToastPosition,
            EnableAnimations = ov.EnableAnimations ?? Settings.EnableAnimations,
            HomeTargetMode = ov.HomeTargetMode ?? Settings.HomeTargetMode,
            HomeSelectedSandboxId = ov.HomeSelectedSandboxId ?? Settings.HomeSelectedSandboxId,
            EnableSidebarMica = ov.EnableSidebarMica ?? Settings.EnableSidebarMica,
            HomeFileDeliveryMode = ov.HomeFileDeliveryMode ?? Settings.HomeFileDeliveryMode,
            DefaultDisableWindowsSecurity = ov.DefaultDisableWindowsSecurity ?? Settings.DefaultDisableWindowsSecurity,
            KeepSandboxWindowsInBackground = ov.KeepSandboxWindowsInBackground ?? Settings.KeepSandboxWindowsInBackground,
            AppDefaults = ov.AppDefaults ?? Settings.AppDefaults,
            // Host proxy preferences are strictly per-SID (never inherited from machine-wide Settings).
            HostProxyMode = ov.HostProxyMode ?? HostProxyMode.System,
            HostCustomProxyUrl = string.IsNullOrWhiteSpace(ov.HostCustomProxyUrl) ? null : ov.HostCustomProxyUrl,
            AllowPrivateLanHostProxy = !string.IsNullOrWhiteSpace(ov.HostCustomProxyUrl) && ov.AllowPrivateLanHostProxy == true,
        };
    }
}

[JsonSourceGenerationOptions(
    PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase,
    WriteIndented = true,
    DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
    UseStringEnumConverter = true)]
[JsonSerializable(typeof(SandvisorStateDocument))]
[JsonSerializable(typeof(SandvisorGlobalSettings))]
[JsonSerializable(typeof(UserSettingsOverride))]
[JsonSerializable(typeof(Dictionary<string, UserSettingsOverride>))]
[JsonSerializable(typeof(BaseImageRecord))]
[JsonSerializable(typeof(SoftwareTemplateRecord))]
[JsonSerializable(typeof(SandboxProfile))]
[JsonSerializable(typeof(GuestLaunchDescriptor))]
[JsonSerializable(typeof(RunningSandboxInfo))]
[JsonSerializable(typeof(WarmStandbyStatus))]
[JsonSerializable(typeof(HostGpuDeviceInfo))]
[JsonSerializable(typeof(HostVpnAdapterInfo))]
[JsonSerializable(typeof(IsoEditionInfo))]
[JsonSerializable(typeof(ActivityLogEntry))]
[JsonSerializable(typeof(IReadOnlyList<ActivityLogEntry>))]
[JsonSerializable(typeof(BuildStepProgress))]
[JsonSerializable(typeof(IReadOnlyList<BuildStepProgress>))]
[JsonSerializable(typeof(IReadOnlyList<HostGpuDeviceInfo>))]
[JsonSerializable(typeof(IReadOnlyList<HostVpnAdapterInfo>))]
[JsonSerializable(typeof(IReadOnlyList<IsoEditionInfo>))]
[JsonSerializable(typeof(IReadOnlyList<RunningSandboxInfo>))]
[JsonSerializable(typeof(FileDeliveryMode))]
[JsonSerializable(typeof(HostProxyMode))]
[JsonSerializable(typeof(TargetDeliveryEntry))]
[JsonSerializable(typeof(IReadOnlyList<TargetDeliveryEntry>))]
[JsonSerializable(typeof(SessionMountInfo))]
[JsonSerializable(typeof(IReadOnlyList<SessionMountInfo>))]
[JsonSerializable(typeof(CopyProgressInfo))]
[JsonSerializable(typeof(IReadOnlyList<CopyProgressInfo>))]
[JsonSerializable(typeof(TemplateSoftwareSource))]
[JsonSerializable(typeof(TemplateSoftwareEntry))]
[JsonSerializable(typeof(IReadOnlyList<TemplateSoftwareEntry>))]
[JsonSerializable(typeof(GuestAppLaunchKind))]
[JsonSerializable(typeof(GuestAppLaunchTarget))]
[JsonSerializable(typeof(AppLaunchModePreference))]
[JsonSerializable(typeof(AppReclickPreference))]
[JsonSerializable(typeof(SandboxAppEntry))]
[JsonSerializable(typeof(IReadOnlyList<SandboxAppEntry>))]
public sealed partial class SandvisorStateJsonContext : JsonSerializerContext;
