using System.Text.Json.Serialization;

namespace Sandvisor.Core.Models;

[JsonConverter(typeof(ResilientJsonStringEnumConverter<UpdateChannel>))]
public enum UpdateChannel
{
    Stable = 0,
    Prerelease = 1,
}

[JsonConverter(typeof(ResilientJsonStringEnumConverter<UpdatePhase>))]
public enum UpdatePhase
{
    DisabledUnsupported = 0,
    Idle = 1,
    Checking = 2,
    UpToDate = 3,
    ChannelAheadOfStable = 4,
    Available = 5,
    Downloading = 6,
    Verifying = 7,
    ReadyToRestart = 8,
    Applying = 9,
    Error = 10,
}

public sealed record UpdateAssetInfo(
    string FileName,
    long SizeBytes,
    string Sha256);

public sealed record UpdateManifest(
    int SchemaVersion,
    string Channel,
    string Version,
    DateTimeOffset PublishedAtUtc,
    int MinWindowsBuild,
    int MinimumSupportedBaseImageFormatVersion,
    int MinimumSupportedTemplateEnvironmentVersion,
    UpdateAssetInfo Asset,
    string? ReleaseNotes = null);

public sealed record GitHubReleaseDto(
    [property: JsonPropertyName("tag_name")] string? TagName = null,
    [property: JsonPropertyName("published_at")] DateTimeOffset? PublishedAt = null,
    [property: JsonPropertyName("body")] string? Body = null);

public sealed record StageUpdatePackageRequest(
    string SourceFilePath,
    string ExpectedVersion,
    string ExpectedSha256,
    UpdateChannel RequestedChannel);

public sealed record UpdateStateSnapshot(
    UpdatePhase Phase,
    UpdateChannel Channel,
    bool AutoCheckEnabled,
    bool AutoDownloadEnabled,
    string CurrentVersion,
    string? TargetVersion = null,
    bool TargetIsPrerelease = false,
    long FileSizeBytes = 0,
    long DownloadedBytes = 0,
    int ProgressPercent = 0,
    bool IsBackgroundDownload = false,
    bool PausedForMeteredNetwork = false,
    bool PausedForLowDiskSpace = false,
    bool PausedForServiceOffline = false,
    bool BlockedByMinWindowsBuild = false,
    int MinimumSupportedBaseImageFormatVersion = GuestEnvironmentCompatibility.MinimumSupportedBaseImageFormatVersion,
    int MinimumSupportedTemplateEnvironmentVersion = GuestEnvironmentCompatibility.MinimumSupportedTemplateEnvironmentVersion,
    string? ReleaseNotesUrl = null,
    DateTimeOffset? PublishedAtUtc = null,
    string? ReleaseNotes = null,
    string? StagedInstallerPath = null,
    string? StagedSha256 = null,
    DateTimeOffset? LastCheckedUtc = null,
    string? StableChannelLatestVersion = null,
    string? ErrorCode = null,
    string? ErrorMessage = null,
    string? JustUpdatedFromVersion = null);

public sealed record UpdaterLocalState(
    UpdateChannel? Channel = null,
    bool AutoCheckEnabled = true,
    bool AutoDownloadEnabled = true,
    string? StableETag = null,
    string? PrereleaseETag = null,
    DateTimeOffset? LastCheckedUtc = null,
    string? SkippedVersion = null,
    string? LastNotifiedVersion = null,
    string? LastRunningVersion = null,
    string? StagedVersion = null,
    UpdateChannel? StagedChannel = null,
    string? StagedInstallerPath = null,
    string? StagedSha256 = null,
    long StagedSizeBytes = 0,
    int StagedMinBaseImageFormatVersion = GuestEnvironmentCompatibility.MinimumSupportedBaseImageFormatVersion,
    int StagedMinTemplateEnvironmentVersion = GuestEnvironmentCompatibility.MinimumSupportedTemplateEnvironmentVersion,
    DateTimeOffset? StagedPublishedAtUtc = null,
    string? StagedReleaseNotes = null);

public sealed record ToastActivationPayload(
    string Action,
    string? SandboxId = null,
    string? OperationId = null);

[JsonSourceGenerationOptions(
    PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase,
    WriteIndented = true,
    DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
    UseStringEnumConverter = true)]
[JsonSerializable(typeof(UpdateManifest))]
[JsonSerializable(typeof(UpdateAssetInfo))]
[JsonSerializable(typeof(GitHubReleaseDto))]
[JsonSerializable(typeof(UpdateStateSnapshot))]
[JsonSerializable(typeof(UpdaterLocalState))]
[JsonSerializable(typeof(StageUpdatePackageRequest))]
[JsonSerializable(typeof(ToastActivationPayload))]
public sealed partial class SandvisorUpdateJsonContext : JsonSerializerContext;
