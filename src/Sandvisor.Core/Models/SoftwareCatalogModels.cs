using System.Text.Json.Serialization;

namespace Sandvisor.Core.Models;

[JsonConverter(typeof(ResilientJsonStringEnumConverter<TemplateSoftwareSource>))]
public enum TemplateSoftwareSource
{
    Store = 0,
    Manual = 1,

    /// <summary>A portable app known only by its desktop or Start menu shortcut.</summary>
    Shortcut = 2,
}

[JsonConverter(typeof(ResilientJsonStringEnumConverter<TemplateSoftwareOperationKind>))]
public enum TemplateSoftwareOperationKind
{
    Install = 0,
    Upgrade = 1,
}

[JsonConverter(typeof(ResilientJsonStringEnumConverter<TemplateSoftwareJobItemStatus>))]
public enum TemplateSoftwareJobItemStatus
{
    Queued = 0,
    Installing = 1,
    Succeeded = 2,
    AlreadyUpToDate = 3,
    Failed = 4,
    Canceled = 5,
}

[JsonConverter(typeof(ResilientJsonStringEnumConverter<TemplateSoftwareJobPhase>))]
public enum TemplateSoftwareJobPhase
{
    Idle = 0,
    PreparingVm = 1,
    PreparingWinGet = 2,
    RunningQueue = 3,
    StoppingQueue = 4,
    RebootingGuest = 5,
    ScanningInventory = 6,
    FinalizingTemplate = 7,
    Completed = 8,
    CompletedWithErrors = 9,
    Canceled = 10,
    Failed = 11,
}

public static class TemplateSoftwareJobActions
{
    public const string Append = "append";
    public const string RemoveQueued = "remove-queued";
    public const string CancelCurrent = "cancel-current";
    public const string CancelAll = "cancel-all";
    public const string SetAutoSeal = "set-auto-seal";
}

/// <summary>
/// One app in a template. <c>IsNewlyFound</c> is true when a disk check found it after the template was edited,
/// false when a store job installed it, and null when neither is known.
/// </summary>
public sealed record TemplateSoftwareEntry(
    string DisplayName,
    string? WingetId = null,
    string? Version = null,
    string? Publisher = null,
    string? Category = null,
    TemplateSoftwareSource Source = TemplateSoftwareSource.Store,
    string? IconKey = null,
    bool NeedsLightBackdrop = false,
    long? EstimatedSizeBytes = null,
    DateTimeOffset? InstalledAtUtc = null,
    GuestAppLaunchTarget? LaunchTarget = null,
    bool? IsLaunchableGuiApp = null,
    bool? IsNewlyFound = null);

public sealed record TemplateSoftwareOperationRequest(
    string WingetId,
    string DisplayName,
    TemplateSoftwareOperationKind Kind = TemplateSoftwareOperationKind.Install,
    string? IconKey = null,
    string? Category = null);

public sealed record StartTemplateSoftwareJobRequest(
    string TemplateId,
    IReadOnlyList<TemplateSoftwareOperationRequest> Operations,
    bool AutoSeal = true,
    bool OpenRdpAfter = false,
    bool TemporaryAllowInternet = false,
    bool RestartMaintenanceForNetwork = false,
    IReadOnlyList<string>? StagedBootstrapPackagePaths = null);

public sealed record ModifyTemplateSoftwareJobRequest(
    string TemplateId,
    string Action,
    IReadOnlyList<TemplateSoftwareOperationRequest>? Operations = null,
    string? TargetWingetId = null,
    bool? AutoSeal = null);

public sealed record TemplateSoftwareJobItemState(
    string WingetId,
    string DisplayName,
    TemplateSoftwareOperationKind Kind,
    TemplateSoftwareJobItemStatus Status,
    string? Detail = null,
    string? DetailKey = null,
    IReadOnlyList<string>? DetailArgs = null,
    string? ErrorCode = null,
    string? InstalledVersion = null,
    long DurationMs = 0,
    bool RequiresReboot = false,
    string? IconKey = null)
{
    [JsonIgnore]
    public bool IsPending => Status is TemplateSoftwareJobItemStatus.Queued or TemplateSoftwareJobItemStatus.Installing;

    [JsonIgnore]
    public bool IsInstalled => Status is TemplateSoftwareJobItemStatus.Succeeded or TemplateSoftwareJobItemStatus.AlreadyUpToDate;
}

public sealed record TemplateSoftwareJobState(
    string OperationId,
    string TemplateId,
    string TemplateName,
    TemplateSoftwareJobPhase Phase,
    bool IsRunning,
    bool IsCompleted,
    bool AutoSeal,
    bool OpenRdpAfter,
    bool PendingReboot,
    bool WinGetReady,
    IReadOnlyList<TemplateSoftwareJobItemState> Items,
    string? LogTail = null,
    DateTimeOffset? StartedAtUtc = null,
    DateTimeOffset? CompletedAtUtc = null,
    string? ErrorMessage = null,
    string? InitiatorSid = null,
    bool CanViewDetails = true,
    bool AutoSealed = false,
    bool ReadyToOpenRdp = false)
{
    /// <summary>
    /// Gets whether the job installs nothing new, so the app can say that it is updating.
    /// </summary>
    [JsonIgnore]
    public bool IsUpdateOnly => Items.Count > 0 && Items.All(static item => item.Kind == TemplateSoftwareOperationKind.Upgrade);

    /// <summary>
    /// Gets whether the queue still takes more apps. It closes before the template restarts, is scanned and is locked.
    /// </summary>
    [JsonIgnore]
    public bool CanAppend => IsRunning
        && Phase is TemplateSoftwareJobPhase.PreparingVm
            or TemplateSoftwareJobPhase.PreparingWinGet
            or TemplateSoftwareJobPhase.RunningQueue;

    /// <summary>
    /// Gets whether there are apps left to cancel. Scanning and locking always run to the end.
    /// </summary>
    [JsonIgnore]
    public bool CanCancel => IsRunning
        && Phase != TemplateSoftwareJobPhase.StoppingQueue
        && Items.Any(static item => item.IsPending);

    /// <summary>
    /// Gets whether the user can still choose if the template is locked at the end.
    /// </summary>
    [JsonIgnore]
    public bool CanChangeAutoSeal => IsRunning && Phase != TemplateSoftwareJobPhase.FinalizingTemplate;
}

public sealed record TemplateSoftwareIconEntry(
    string IconKey,
    string PngBase64,
    bool NeedsLightBackdrop = false);

public sealed record TemplateSoftwareIconsResponse(
    string TemplateId,
    IReadOnlyList<TemplateSoftwareIconEntry> Icons);

// ---------- GuestAgent HvSocket Software Payloads ----------

public sealed record GuestWinGetBootstrapRequest(
    string GuestUsername,
    string GuestPassword,
    IReadOnlyList<string>? StagedPackageGuestPaths = null,
    int TimeoutSeconds = 180);

public sealed record GuestWinGetReadyResult(
    bool IsReady,
    string? WingetExecutablePath = null,
    string? WingetVersion = null,
    bool BootstrappedNow = false,
    string? DiagnosticMessage = null,
    bool RequiresRebootForServices = false);

public sealed record GuestSoftwareOpRequest(
    string WingetId,
    TemplateSoftwareOperationKind Kind,
    string GuestUsername,
    string GuestPassword,
    string? WingetExecutablePath = null,
    int TimeoutSeconds = 900);

public sealed record GuestSoftwareOpResult(
    string WingetId,
    TemplateSoftwareOperationKind Kind,
    bool Succeeded,
    int ExitCode,
    bool AlreadyUpToDate = false,
    bool RequiresReboot = false,
    string? InstalledVersion = null,
    string? ErrorCode = null,
    string? DiagnosticTail = null,
    long DurationMs = 0);

public sealed record GuestSoftwareScanRequest(
    string GuestUsername,
    string? GuestPassword = null,
    string? WingetExecutablePath = null,
    IReadOnlyList<string>? ExcludedGuestPrefixes = null,
    IReadOnlyList<string>? SkipIconWingetIds = null,
    int MaxIcons = 64);

public sealed record GuestInstalledSoftwareScanResult(
    IReadOnlyList<TemplateSoftwareEntry> Entries,
    IReadOnlyList<TemplateSoftwareIconEntry> ExtractedIcons,
    IReadOnlyList<string>? BuiltInApps = null);

// ---------- Curated Store Catalog (gh-pages catalog/v1/manifest.json) ----------

public sealed record SoftwareCatalogLocalizedText(
    string EnUs,
    string? ZhCn = null,
    string? ZhTw = null,
    string? JaJp = null)
{
    public string Resolve(string languageCode)
    {
        if (string.IsNullOrWhiteSpace(languageCode))
        {
            return EnUs;
        }

        string normalized = languageCode.Trim();
        if (normalized.Equals("zh-CN", StringComparison.OrdinalIgnoreCase) && !string.IsNullOrWhiteSpace(ZhCn))
        {
            return ZhCn;
        }

        if (normalized.Equals("zh-TW", StringComparison.OrdinalIgnoreCase) && !string.IsNullOrWhiteSpace(ZhTw))
        {
            return ZhTw;
        }

        if (normalized.Equals("ja-JP", StringComparison.OrdinalIgnoreCase) && !string.IsNullOrWhiteSpace(JaJp))
        {
            return JaJp;
        }

        return EnUs;
    }
}

public sealed record SoftwareCatalogBootstrapAsset(
    string FileName,
    string Url,
    string Sha256,
    long SizeBytes,
    bool IsDependency = false);

public sealed record SoftwareCatalogEntry(
    string WingetId,
    string DisplayName,
    string Category,
    SoftwareCatalogLocalizedText? Summary,
    string IconKey,
    string? IconRelativePath = null,
    string? IconSha256 = null,
    bool NeedsLightBackdrop = false,
    string? LatestVersion = null,
    int EstimatedSizeMb = 0,
    SoftwareCatalogLocalizedText? NoteTip = null,
    IReadOnlyList<string>? SearchKeywords = null,
    string? Publisher = null,
    string? HomepageUrl = null,
    string? License = null,
    string? LicenseUrl = null);

public sealed record SoftwareCatalogCombo(
    string Id,
    SoftwareCatalogLocalizedText Name,
    IReadOnlyList<string> WingetIds);

public sealed record SoftwareCatalogManifest(
    int SchemaVersion,
    DateTimeOffset UpdatedAtUtc,
    IReadOnlyList<SoftwareCatalogEntry> Entries,
    IReadOnlyList<SoftwareCatalogCombo> Combos,
    IReadOnlyList<SoftwareCatalogBootstrapAsset>? WinGetBootstrapAssets = null);

public sealed record WingetCommunityPackage(
    string WingetId,
    string Name,
    string? LatestVersion = null,
    string? Moniker = null,
    string? Publisher = null);

public sealed record WingetIndexPackageRecord(
    string WingetId,
    string Name,
    string? LatestVersion = null,
    string? Moniker = null,
    string? Publisher = null,
    string? PackageHashHex = null);

public sealed record WingetPackageDetails(
    string WingetId,
    string PackageName,
    string? PackageVersion = null,
    string? Publisher = null,
    string? Author = null,
    string? Copyright = null,
    string? ShortDescription = null,
    string? Description = null,
    string? PackageUrl = null,
    string? PublisherUrl = null,
    string? PublisherSupportUrl = null,
    string? License = null,
    string? LicenseUrl = null,
    string? ReleaseDate = null,
    string? ReleaseNotes = null,
    string? ReleaseNotesUrl = null,
    string? InstallerType = null,
    string? Architecture = null,
    string? Scope = null,
    string? InstallerUrl = null,
    string? InstallerSha256 = null,
    string? ManifestWebUrl = null,
    IReadOnlyList<string>? Tags = null);

public sealed record LearnedCommunityIconRecord(
    string WingetId,
    string FileName,
    string? Version,
    bool NeedsLightBackdrop,
    DateTimeOffset UpdatedAtUtc);

[JsonSourceGenerationOptions(
    PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase,
    WriteIndented = true,
    DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
    UseStringEnumConverter = true)]
[JsonSerializable(typeof(SoftwareCatalogManifest))]
[JsonSerializable(typeof(SoftwareCatalogEntry))]
[JsonSerializable(typeof(IReadOnlyList<SoftwareCatalogEntry>))]
[JsonSerializable(typeof(SoftwareCatalogCombo))]
[JsonSerializable(typeof(IReadOnlyList<SoftwareCatalogCombo>))]
[JsonSerializable(typeof(SoftwareCatalogLocalizedText))]
[JsonSerializable(typeof(SoftwareCatalogBootstrapAsset))]
[JsonSerializable(typeof(IReadOnlyList<SoftwareCatalogBootstrapAsset>))]
[JsonSerializable(typeof(TemplateSoftwareIconEntry))]
[JsonSerializable(typeof(IReadOnlyList<TemplateSoftwareIconEntry>))]
[JsonSerializable(typeof(TemplateSoftwareIconsResponse))]
[JsonSerializable(typeof(LearnedCommunityIconRecord))]
[JsonSerializable(typeof(IReadOnlyList<LearnedCommunityIconRecord>))]
[JsonSerializable(typeof(GuestAppLaunchKind))]
[JsonSerializable(typeof(GuestAppLaunchTarget))]
public sealed partial class SandvisorCatalogJsonContext : JsonSerializerContext;
