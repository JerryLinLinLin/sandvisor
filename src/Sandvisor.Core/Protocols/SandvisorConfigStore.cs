using System.Globalization;
using System.Text.Json;
using Sandvisor.Core.Interop;
using Sandvisor.Core.Models;
using Sandvisor.Core.Shell;
using Sandvisor.Core.Software;

namespace Sandvisor.Core.Protocols;

public sealed class SandvisorConfigStore : IDisposable
{
    public const int CurrentSchemaVersion = 5;
    public const int MaxUserSettingsEntries = SandvisorSettingsBounds.MaxUserSettingsEntries;
    public const string StateFileName = "state.json";
    public const string BaseImagesDirectoryName = "base-images";
    public const string TemplatesDirectoryName = "templates";
    public const string SandboxesDirectoryName = "sandboxes";
    public const string SnapshotsDirectoryName = "snapshots";
    public const string EphemeralDirectoryName = "ephemeral";
    public const string CacheDirectoryName = "cache";
    public const string ActivityDirectoryName = "activity";

    private readonly SemaphoreSlim _gate = new(1, 1);
    private SandvisorStateDocument? _cachedState;
    private bool _disposed;

    public SandvisorConfigStore(string dataRootPath = SandvisorConstants.DefaultDataRoot)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(dataRootPath);

        DataRootPath = Path.GetFullPath(dataRootPath);
        StateFilePath = Path.Combine(DataRootPath, StateFileName);
        BaseImagesDirectory = Path.Combine(DataRootPath, BaseImagesDirectoryName);
        TemplatesDirectory = Path.Combine(DataRootPath, TemplatesDirectoryName);
        SandboxesDirectory = Path.Combine(DataRootPath, SandboxesDirectoryName);
        SnapshotsDirectory = Path.Combine(DataRootPath, SnapshotsDirectoryName);
        EphemeralDirectory = Path.Combine(DataRootPath, EphemeralDirectoryName);
        CacheDirectory = Path.Combine(DataRootPath, CacheDirectoryName);
        ActivityDirectory = Path.Combine(DataRootPath, ActivityDirectoryName);
    }

    public string DataRootPath { get; }

    public string StateFilePath { get; }

    public string BaseImagesDirectory { get; }

    public string TemplatesDirectory { get; }

    public string SandboxesDirectory { get; }

    public string SnapshotsDirectory { get; }

    public string EphemeralDirectory { get; }

    public string CacheDirectory { get; }

    public string ActivityDirectory { get; }

    public bool RecoveredFromCorruptState { get; private set; }

    public void EnsureDirectoryStructure(bool takeOwnershipIfExistingRealDirectory = false)
    {
        EnsureDirectoryStructure(DataRootPath, takeOwnershipIfExistingRealDirectory);
    }

    public static void EnsureDirectoryStructure(
        string dataRootPath,
        bool takeOwnershipIfExistingRealDirectory = false)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(dataRootPath);

        string fullRoot = Path.GetFullPath(dataRootPath);
        if (ProcessTokenHelper.IsCurrentProcessElevatedAdmin())
        {
            _ = DirectoryAclHelper.EnsureAdminOnlyDirectoryAtomically(
                fullRoot,
                quarantineUntrustedExisting: false,
                takeOwnershipIfExistingRealDirectory: takeOwnershipIfExistingRealDirectory);
        }
        else
        {
            Directory.CreateDirectory(fullRoot);
        }

        CreateSubdirectories(fullRoot);
    }

    /// <summary>
    /// Creates what is missing while sandboxes may start or run. <see cref="EnsureDirectoryStructure(bool)"/> also resets
    /// the permissions of every file, and a sandbox cannot start when it loses the access to its parent disks just then.
    /// </summary>
    public void EnsureDirectoriesExist()
    {
        if (!Directory.Exists(DataRootPath))
        {
            EnsureDirectoryStructure();
            return;
        }

        if (ProcessTokenHelper.IsCurrentProcessElevatedAdmin())
        {
            DirectoryAclHelper.VerifyAdminOnlyDirectoryRoot(DataRootPath);
        }

        CreateSubdirectories(DataRootPath);
    }

    private static void CreateSubdirectories(string fullRoot)
    {
        Directory.CreateDirectory(Path.Combine(fullRoot, BaseImagesDirectoryName));
        Directory.CreateDirectory(Path.Combine(fullRoot, TemplatesDirectoryName));
        Directory.CreateDirectory(Path.Combine(fullRoot, SandboxesDirectoryName));
        Directory.CreateDirectory(Path.Combine(fullRoot, SnapshotsDirectoryName));
        Directory.CreateDirectory(Path.Combine(fullRoot, EphemeralDirectoryName));
        Directory.CreateDirectory(Path.Combine(fullRoot, CacheDirectoryName));
        Directory.CreateDirectory(Path.Combine(fullRoot, ActivityDirectoryName));
    }

    public async Task<SandvisorStateDocument> GetStateAsync(CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);

        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            return await GetOrLoadUnlockedAsync(cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            _gate.Release();
        }
    }

    public async Task<SandvisorStateDocument> ReloadAsync(CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);

        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            _cachedState = null;
            return await GetOrLoadUnlockedAsync(cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            _gate.Release();
        }
    }

    public async Task SaveStateAsync(
        SandvisorStateDocument document,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(document);
        ObjectDisposedException.ThrowIf(_disposed, this);

        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            await SaveUnlockedAsync(document, cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            _gate.Release();
        }
    }

    public async Task<SandvisorGlobalSettings> GetSettingsAsync(CancellationToken cancellationToken = default)
    {
        SandvisorStateDocument state = await GetStateAsync(cancellationToken).ConfigureAwait(false);
        return state.Settings;
    }

    public Task<SandvisorGlobalSettings> UpdateSettingsAsync(
        SandvisorGlobalSettings settings,
        CancellationToken cancellationToken = default) =>
        UpdateAdminSettingsAsync(callerSid: null, settings, cancellationToken);

    public Task<SandvisorGlobalSettings> UpdateAdminSettingsAsync(
        string? callerSid,
        SandvisorGlobalSettings settings,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(settings);
        ArgumentException.ThrowIfNullOrWhiteSpace(settings.DataRootPath, nameof(settings));

        return MutateStateAsync(
            state =>
            {
                string? selectedSandboxId = string.IsNullOrWhiteSpace(settings.HomeSelectedSandboxId)
                    ? null
                    : settings.HomeSelectedSandboxId.Trim();

                string currentRootNormalized = Path.TrimEndingDirectorySeparator(Path.GetFullPath(state.Settings.DataRootPath));
                string rawIncomingRoot = settings.DataRootPath.Trim().Trim('"').Trim();
                bool dataRootChanged = !string.Equals(
                    currentRootNormalized,
                    Path.TrimEndingDirectorySeparator(rawIncomingRoot.Replace('/', '\\')),
                    StringComparison.OrdinalIgnoreCase);

                string resolvedDataRoot;
                if (dataRootChanged)
                {
                    if (!HostPathMappingPolicy.TryValidateDataRootPath(
                            settings.DataRootPath,
                            out string validatedRoot,
                            out string validationError,
                            out bool isPolicyBlock))
                    {
                        if (isPolicyBlock)
                        {
                            throw new UnauthorizedAccessException(validationError);
                        }

                        throw new ArgumentException(validationError, nameof(settings));
                    }

                    resolvedDataRoot = validatedRoot;
                    // Re-evaluate against normalized existing root in case only casing/slashes differed.
                    dataRootChanged = !string.Equals(
                        currentRootNormalized,
                        Path.TrimEndingDirectorySeparator(resolvedDataRoot),
                        StringComparison.OrdinalIgnoreCase);
                }
                else
                {
                    resolvedDataRoot = currentRootNormalized;
                }

                SandvisorStateNormalizer.NormalizeHostProxySettings(
                    settings.HostProxyMode,
                    settings.HostCustomProxyUrl,
                    settings.AllowPrivateLanHostProxy,
                    out HostProxyMode callerProxyMode,
                    out string? callerCustomProxyUrl,
                    out bool callerAllowPrivateLanProxy);

                SandvisorGlobalSettings normalized = SandvisorStateNormalizer.NormalizeSettings(
                    settings with
                    {
                        DataRootPath = resolvedDataRoot,
                        HomeSelectedSandboxId = null,
                        HostProxyMode = HostProxyMode.System,
                        HostCustomProxyUrl = null,
                        AllowPrivateLanHostProxy = false,
                    },
                    DataRootPath);

                if (dataRootChanged)
                {
                    EnsureDirectoryStructure(normalized.DataRootPath, takeOwnershipIfExistingRealDirectory: true);
                }
                else
                {
                    EnsureDirectoriesExist();
                }

                Dictionary<string, UserSettingsOverride>? updatedUserSettings = state.UserSettings is not null
                    ? new Dictionary<string, UserSettingsOverride>(state.UserSettings, StringComparer.OrdinalIgnoreCase)
                    : null;

                string? normalizedSid = SandvisorStateNormalizer.TryNormalizeUserSid(callerSid);
                if (normalizedSid is not null)
                {
                    // Admin update sets machine-wide settings, clears overlapping admin overrides,
                    // and keeps strictly per-SID state (HomeSelectedSandboxId + host proxy) isolated
                    // in UserSettings[adminSid] so an admin's personal proxy never contaminates other users.
                    var adminPerSidOverride = new UserSettingsOverride(
                        HomeSelectedSandboxId: selectedSandboxId,
                        HostProxyMode: callerProxyMode != HostProxyMode.System ? callerProxyMode : null,
                        HostCustomProxyUrl: callerCustomProxyUrl,
                        AllowPrivateLanHostProxy: callerCustomProxyUrl is not null && callerAllowPrivateLanProxy ? true : null);

                    if (!adminPerSidOverride.IsEmpty())
                    {
                        updatedUserSettings ??= new Dictionary<string, UserSettingsOverride>(StringComparer.OrdinalIgnoreCase);
                        if (!updatedUserSettings.ContainsKey(normalizedSid) && updatedUserSettings.Count >= MaxUserSettingsEntries)
                        {
                            throw new InvalidOperationException(
                                $"Maximum per-user settings capacity ({MaxUserSettingsEntries} users) has been reached.");
                        }

                        updatedUserSettings[normalizedSid] = adminPerSidOverride;
                    }
                    else if (updatedUserSettings is not null)
                    {
                        updatedUserSettings.Remove(normalizedSid);
                        if (updatedUserSettings.Count == 0)
                        {
                            updatedUserSettings = null;
                        }
                    }
                }

                SandvisorStateDocument updated = state with
                {
                    Settings = normalized,
                    UserSettings = updatedUserSettings,
                };
                return (updated, updated.GetEffectiveSettingsForUser(normalizedSid));
            },
            cancellationToken);
    }

    public Task<SandvisorGlobalSettings> UpdateUserSettingsAsync(
        string callerSid,
        SandvisorGlobalSettings incomingSettings,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(callerSid);
        ArgumentNullException.ThrowIfNull(incomingSettings);

        string normalizedSid = SandvisorStateNormalizer.TryNormalizeUserSid(callerSid)
            ?? throw new ArgumentException($"Caller SID '{callerSid}' is not a valid Windows SID.", nameof(callerSid));

        return MutateStateAsync(
            state =>
            {
                SandvisorGlobalSettings normalizedIncoming = SandvisorStateNormalizer.NormalizeSettings(
                    incomingSettings with
                    {
                        DataRootPath = state.Settings.DataRootPath,
                    },
                    DataRootPath);

                UserSettingsOverride diff = SandvisorStateNormalizer.BuildUserSettingsOverrideDiff(
                    state.Settings,
                    normalizedIncoming);
                Dictionary<string, UserSettingsOverride>? updatedUserSettings = state.UserSettings is not null
                    ? new Dictionary<string, UserSettingsOverride>(state.UserSettings, StringComparer.OrdinalIgnoreCase)
                    : null;

                if (diff.IsEmpty())
                {
                    if (updatedUserSettings is not null)
                    {
                        updatedUserSettings.Remove(normalizedSid);
                        if (updatedUserSettings.Count == 0)
                        {
                            updatedUserSettings = null;
                        }
                    }
                }
                else
                {
                    updatedUserSettings ??= new Dictionary<string, UserSettingsOverride>(StringComparer.OrdinalIgnoreCase);
                    if (!updatedUserSettings.ContainsKey(normalizedSid) && updatedUserSettings.Count >= MaxUserSettingsEntries)
                    {
                        throw new InvalidOperationException(
                            $"Maximum per-user settings capacity ({MaxUserSettingsEntries} users) has been reached.");
                    }

                    updatedUserSettings[normalizedSid] = diff;
                }

                SandvisorStateDocument updated = state with { UserSettings = updatedUserSettings };
                return (updated, updated.GetEffectiveSettingsForUser(normalizedSid));
            },
            cancellationToken);
    }

    public Task<bool> TryMigrateUserHostProxyAsync(
        string userSid,
        HostProxyMode mode,
        string? customProxyUrl,
        bool allowPrivateLanHostProxy,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(userSid);

        string normalizedSid = SandvisorStateNormalizer.TryNormalizeUserSid(userSid)
            ?? throw new ArgumentException($"User SID '{userSid}' is not a valid Windows SID.", nameof(userSid));

        SandvisorStateNormalizer.NormalizeHostProxySettings(
            mode,
            customProxyUrl,
            allowPrivateLanHostProxy,
            out HostProxyMode normalizedMode,
            out string? normalizedUrl,
            out bool normalizedAllowPrivateLan);

        if (normalizedMode == HostProxyMode.System && normalizedUrl is null)
        {
            return Task.FromResult(false);
        }

        return MutateStateAsync(
            state =>
            {
                if (state.TryGetUserSettingsOverride(normalizedSid, out UserSettingsOverride? existing)
                    && existing is not null
                    && (existing.HostProxyMode.HasValue || !string.IsNullOrWhiteSpace(existing.HostCustomProxyUrl)))
                {
                    // User already has an explicit host proxy configuration in state.json; never overwrite it.
                    return (null, false);
                }

                Dictionary<string, UserSettingsOverride> updatedUserSettings = state.UserSettings is not null
                    ? new Dictionary<string, UserSettingsOverride>(state.UserSettings, StringComparer.OrdinalIgnoreCase)
                    : new Dictionary<string, UserSettingsOverride>(StringComparer.OrdinalIgnoreCase);

                if (!updatedUserSettings.ContainsKey(normalizedSid) && updatedUserSettings.Count >= MaxUserSettingsEntries)
                {
                    return (null, false);
                }

                UserSettingsOverride baseOverride = existing ?? new UserSettingsOverride();
                UserSettingsOverride merged = baseOverride with
                {
                    HostProxyMode = normalizedMode != HostProxyMode.System ? normalizedMode : null,
                    HostCustomProxyUrl = normalizedUrl,
                    AllowPrivateLanHostProxy = normalizedUrl is not null && normalizedAllowPrivateLan ? true : null,
                };

                if (merged.IsEmpty())
                {
                    return (null, false);
                }

                updatedUserSettings[normalizedSid] = merged;
                return (state with { UserSettings = updatedUserSettings }, true);
            },
            cancellationToken);
    }

    public async Task<IReadOnlyList<BaseImageRecord>> GetBaseImagesAsync(
        CancellationToken cancellationToken = default)
    {
        SandvisorStateDocument state = await GetStateAsync(cancellationToken).ConfigureAwait(false);
        return state.BaseImages;
    }

    public async Task<BaseImageRecord?> GetBaseImageAsync(
        string baseImageId,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(baseImageId);

        SandvisorStateDocument state = await GetStateAsync(cancellationToken).ConfigureAwait(false);
        int index = FindIndexById(state.BaseImages, baseImageId, static item => item.Id);
        return index >= 0 ? state.BaseImages[index] : null;
    }

    public Task<BaseImageRecord> UpsertBaseImageAsync(
        BaseImageRecord baseImage,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(baseImage);
        ArgumentException.ThrowIfNullOrWhiteSpace(baseImage.Id, nameof(baseImage));

        return MutateStateAsync(
            state =>
            {
                List<BaseImageRecord> baseImages = [.. state.BaseImages];
                int index = FindIndexById(baseImages, baseImage.Id, static item => item.Id);
                if (index >= 0)
                {
                    baseImages[index] = baseImage;
                }
                else
                {
                    baseImages.Add(baseImage);
                }

                return (state with { BaseImages = baseImages }, baseImage);
            },
            cancellationToken);
    }

    public Task<BaseImageRecord?> TryUpdateBaseImageAsync(
        string baseImageId,
        Func<BaseImageRecord, BaseImageRecord> updater,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(baseImageId);
        ArgumentNullException.ThrowIfNull(updater);

        return MutateStateAsync<BaseImageRecord?>(
            state =>
            {
                List<BaseImageRecord> baseImages = [.. state.BaseImages];
                int index = FindIndexById(baseImages, baseImageId, static item => item.Id);
                if (index < 0)
                {
                    return (null, null);
                }

                BaseImageRecord updatedBaseImage = updater(baseImages[index])
                    ?? throw new InvalidOperationException("Base image updater delegate returned null.");

                if (Equals(baseImages[index], updatedBaseImage))
                {
                    return (null, updatedBaseImage);
                }

                baseImages[index] = updatedBaseImage;
                return (state with { BaseImages = baseImages }, updatedBaseImage);
            },
            cancellationToken);
    }

    public Task<bool> DeleteBaseImageAsync(
        string baseImageId,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(baseImageId);

        return MutateStateAsync(
            state =>
            {
                List<BaseImageRecord> baseImages = [.. state.BaseImages];
                int index = FindIndexById(baseImages, baseImageId, static item => item.Id);
                if (index < 0)
                {
                    return (null, false);
                }

                baseImages.RemoveAt(index);
                return (state with { BaseImages = baseImages }, true);
            },
            cancellationToken);
    }

    public async Task<IReadOnlyList<SoftwareTemplateRecord>> GetTemplatesAsync(
        CancellationToken cancellationToken = default)
    {
        SandvisorStateDocument state = await GetStateAsync(cancellationToken).ConfigureAwait(false);
        return state.Templates;
    }

    public async Task<SoftwareTemplateRecord?> GetTemplateAsync(
        string templateId,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(templateId);

        SandvisorStateDocument state = await GetStateAsync(cancellationToken).ConfigureAwait(false);
        int index = FindIndexById(state.Templates, templateId, static item => item.Id);
        return index >= 0 ? state.Templates[index] : null;
    }

    public Task<SoftwareTemplateRecord> UpsertTemplateAsync(
        SoftwareTemplateRecord template,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(template);
        ArgumentException.ThrowIfNullOrWhiteSpace(template.Id, nameof(template));

        return MutateStateAsync(
            state =>
            {
                List<SoftwareTemplateRecord> templates = [.. state.Templates];
                int index = FindIndexById(templates, template.Id, static item => item.Id);
                if (index >= 0)
                {
                    templates[index] = template;
                }
                else
                {
                    templates.Add(template);
                }

                return (state with { Templates = templates }, template);
            },
            cancellationToken);
    }

    public Task<SoftwareTemplateRecord?> UpdateTemplateAsync(
        string templateId,
        Func<SoftwareTemplateRecord, SoftwareTemplateRecord> updater,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(templateId);
        ArgumentNullException.ThrowIfNull(updater);

        return MutateStateAsync<SoftwareTemplateRecord?>(
            state =>
            {
                List<SoftwareTemplateRecord> templates = [.. state.Templates];
                int index = FindIndexById(templates, templateId, static item => item.Id);
                if (index < 0)
                {
                    return (null, null);
                }

                SoftwareTemplateRecord updatedTemplate = updater(templates[index]);
                templates[index] = updatedTemplate;
                return (state with { Templates = templates }, updatedTemplate);
            },
            cancellationToken);
    }

    /// <summary>
    /// Saves the result of a software check. The saved apps of every user whose software was uninstalled from the
    /// template are removed in the same write.
    /// </summary>
    public Task<SoftwareTemplateRecord?> UpdateTemplateSoftwareAsync(
        string templateId,
        Func<SoftwareTemplateRecord, SoftwareTemplateRecord> updater,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(templateId);
        ArgumentNullException.ThrowIfNull(updater);

        return MutateStateAsync<SoftwareTemplateRecord?>(
            state =>
            {
                List<SoftwareTemplateRecord> templates = [.. state.Templates];
                int index = FindIndexById(templates, templateId, static item => item.Id);
                if (index < 0)
                {
                    return (null, null);
                }

                SoftwareTemplateRecord before = templates[index];
                SoftwareTemplateRecord after = updater(before);
                templates[index] = after;
                IReadOnlyList<SandboxAppEntry>? apps = TemplateSoftwareMerger.RemoveUninstalledApps(
                    state.Apps,
                    templateId,
                    before.SoftwareInventory,
                    after.SoftwareInventory);
                return (state with { Templates = templates, Apps = apps }, after);
            },
            cancellationToken);
    }

    public Task<bool> DeleteTemplateAsync(
        string templateId,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(templateId);

        return MutateStateAsync(
            state =>
            {
                List<SoftwareTemplateRecord> templates = [.. state.Templates];
                int index = FindIndexById(templates, templateId, static item => item.Id);
                if (index < 0)
                {
                    return (null, false);
                }

                templates.RemoveAt(index);

                SandvisorGlobalSettings settings = string.Equals(
                    state.Settings.DefaultTemplateId,
                    templateId,
                    StringComparison.OrdinalIgnoreCase)
                    ? state.Settings with { DefaultTemplateId = null }
                    : state.Settings;

                Dictionary<string, UserSettingsOverride>? updatedUserSettings =
                    SandvisorStateNormalizer.ClearDeletedTemplateFromUserSettings(
                        state.UserSettings,
                        templateId);

                IReadOnlyList<SandboxAppEntry>? updatedApps = ClearDeletedTemplateFromApps(
                    state.Apps,
                    templateId);

                SandvisorStateDocument updated = state with
                {
                    Settings = settings,
                    Templates = templates,
                    UserSettings = updatedUserSettings,
                    Apps = updatedApps,
                };
                return (updated, true);
            },
            cancellationToken);
    }

    public async Task<IReadOnlyList<SandboxProfile>> GetSandboxesAsync(
        CancellationToken cancellationToken = default)
    {
        SandvisorStateDocument state = await GetStateAsync(cancellationToken).ConfigureAwait(false);
        return state.Sandboxes;
    }

    public async Task<SandboxProfile?> GetSandboxAsync(
        string sandboxId,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(sandboxId);

        SandvisorStateDocument state = await GetStateAsync(cancellationToken).ConfigureAwait(false);
        int index = FindIndexById(state.Sandboxes, sandboxId, static item => item.Id);
        return index >= 0 ? state.Sandboxes[index] : null;
    }

    public Task<SandboxProfile> UpsertSandboxAsync(
        SandboxProfile sandbox,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(sandbox);
        ArgumentException.ThrowIfNullOrWhiteSpace(sandbox.Id, nameof(sandbox));

        return MutateStateAsync(
            state =>
            {
                List<SandboxProfile> sandboxes = [.. state.Sandboxes];
                int index = FindIndexById(sandboxes, sandbox.Id, static item => item.Id);
                if (index >= 0)
                {
                    sandboxes[index] = sandbox;
                }
                else
                {
                    sandboxes.Add(sandbox);
                }

                return (state with { Sandboxes = sandboxes }, sandbox);
            },
            cancellationToken);
    }

    public Task<SandboxProfile> UpdateSandboxAsync(
        string sandboxId,
        Func<SandboxProfile, SandboxProfile> updater,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(sandboxId);
        ArgumentNullException.ThrowIfNull(updater);

        return MutateStateAsync(
            state =>
            {
                List<SandboxProfile> sandboxes = [.. state.Sandboxes];
                int index = FindIndexById(sandboxes, sandboxId, static item => item.Id);
                if (index < 0)
                {
                    throw new KeyNotFoundException($"Sandbox profile '{sandboxId}' was not found.");
                }

                SandboxProfile updatedSandbox = updater(sandboxes[index])
                    ?? throw new InvalidOperationException("Sandbox updater delegate returned null.");

                sandboxes[index] = updatedSandbox;
                return (state with { Sandboxes = sandboxes }, updatedSandbox);
            },
            cancellationToken);
    }

    public Task<bool> DeleteSandboxAsync(
        string sandboxId,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(sandboxId);

        return MutateStateAsync(
            state =>
            {
                List<SandboxProfile> sandboxes = [.. state.Sandboxes];
                int index = FindIndexById(sandboxes, sandboxId, static item => item.Id);
                if (index < 0)
                {
                    return (null, false);
                }

                sandboxes.RemoveAt(index);

                SandvisorGlobalSettings settings = string.Equals(
                    state.Settings.HomeSelectedSandboxId,
                    sandboxId,
                    StringComparison.OrdinalIgnoreCase)
                    ? state.Settings with { HomeSelectedSandboxId = null }
                    : state.Settings;

                Dictionary<string, UserSettingsOverride>? updatedUserSettings =
                    SandvisorStateNormalizer.ClearDeletedSandboxFromUserSettings(
                        state.UserSettings,
                        sandboxId);

                IReadOnlyList<SandboxAppEntry>? updatedApps = ClearDeletedSandboxFromApps(
                    state.Apps,
                    sandboxId);

                SandvisorStateDocument updated = state with
                {
                    Settings = settings,
                    Sandboxes = sandboxes,
                    UserSettings = updatedUserSettings,
                    Apps = updatedApps,
                };
                return (updated, true);
            },
            cancellationToken);
    }

    public Task<SandboxAppEntry> UpsertAppAsync(
        SandboxAppEntry appEntry,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(appEntry);
        ArgumentException.ThrowIfNullOrWhiteSpace(appEntry.Id, nameof(appEntry));

        return MutateStateAsync(
            state =>
            {
                List<SandboxAppEntry> apps = state.Apps is { Count: > 0 } ? [.. state.Apps] : [];
                int index = FindIndexById(apps, appEntry.Id, static item => item.Id);
                if (index >= 0)
                {
                    apps[index] = appEntry;
                }
                else
                {
                    apps.Add(appEntry);
                }

                return (state with { Apps = apps }, appEntry);
            },
            cancellationToken);
    }

    public Task<TResult> MutateAppStateAsync<TResult>(
        Func<SandvisorStateDocument, (SandvisorStateDocument? UpdatedState, TResult Result)> mutator,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(mutator);
        return MutateStateAsync(mutator, cancellationToken);
    }

    private static IReadOnlyList<SandboxAppEntry>? ClearDeletedTemplateFromApps(
        IReadOnlyList<SandboxAppEntry>? apps,
        string deletedTemplateId)
    {
        if (apps is not { Count: > 0 })
        {
            return apps;
        }

        List<SandboxAppEntry>? filtered = null;
        for (int i = 0; i < apps.Count; i++)
        {
            if (string.Equals(apps[i].TemplateId, deletedTemplateId, StringComparison.OrdinalIgnoreCase))
            {
                if (filtered is null)
                {
                    filtered = new List<SandboxAppEntry>(apps.Count - 1);
                    for (int j = 0; j < i; j++)
                    {
                        filtered.Add(apps[j]);
                    }
                }
            }
            else
            {
                filtered?.Add(apps[i]);
            }
        }

        if (filtered is null)
        {
            return apps;
        }

        return filtered;
    }

    private static IReadOnlyList<SandboxAppEntry>? ClearDeletedSandboxFromApps(
        IReadOnlyList<SandboxAppEntry>? apps,
        string deletedSandboxId)
    {
        if (apps is not { Count: > 0 })
        {
            return apps;
        }

        List<SandboxAppEntry>? updated = null;
        for (int i = 0; i < apps.Count; i++)
        {
            SandboxAppEntry entry = apps[i];
            if (string.Equals(entry.BoundPersistentSandboxId, deletedSandboxId, StringComparison.OrdinalIgnoreCase))
            {
                AppLaunchModePreference launchMode = entry.LaunchMode == AppLaunchModePreference.Persistent
                    ? AppLaunchModePreference.Ask
                    : entry.LaunchMode;
                updated ??= [.. apps];
                updated[i] = entry with
                {
                    BoundPersistentSandboxId = null,
                    LaunchMode = launchMode,
                    ReclickMode = entry.ReclickMode.AlignTo(launchMode),
                    UpdatedAtUtc = DateTimeOffset.UtcNow,
                };
            }
        }

        return updated ?? apps;
    }

    public Task<int> BackfillMissingSandboxOwnersAsync(
        string defaultOwnerSid,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(defaultOwnerSid);

        string normalizedSid = defaultOwnerSid.Trim();
        return MutateStateAsync(
            state =>
            {
                int updatedCount = 0;
                List<SandboxProfile>? updatedSandboxes = null;

                for (int i = 0; i < state.Sandboxes.Count; i++)
                {
                    SandboxProfile sandbox = state.Sandboxes[i];
                    if (string.IsNullOrWhiteSpace(sandbox.OwnerSid))
                    {
                        updatedSandboxes ??= [.. state.Sandboxes];
                        updatedSandboxes[i] = sandbox with { OwnerSid = normalizedSid };
                        updatedCount++;
                    }
                }

                if (updatedCount == 0 || updatedSandboxes is null)
                {
                    return (null, 0);
                }

                return (state with { Sandboxes = updatedSandboxes }, updatedCount);
            },
            cancellationToken);
    }

    public async Task<IReadOnlyList<SnapshotRecord>> GetSnapshotsAsync(
        string sandboxId,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(sandboxId);

        SandboxProfile sandbox = await GetSandboxAsync(sandboxId, cancellationToken).ConfigureAwait(false)
            ?? throw new KeyNotFoundException($"Sandbox profile '{sandboxId}' was not found.");

        return sandbox.Snapshots;
    }

    public async Task<SnapshotRecord?> GetSnapshotAsync(
        string sandboxId,
        string snapshotId,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(sandboxId);
        ArgumentException.ThrowIfNullOrWhiteSpace(snapshotId);

        SandboxProfile? sandbox = await GetSandboxAsync(sandboxId, cancellationToken).ConfigureAwait(false);
        if (sandbox is null)
        {
            return null;
        }

        int index = FindIndexById(sandbox.Snapshots, snapshotId, static item => item.Id);
        return index >= 0 ? sandbox.Snapshots[index] : null;
    }

    public Task<SnapshotRecord> AddSnapshotAsync(
        string sandboxId,
        SnapshotRecord snapshot,
        string? updatedActiveVhdxPath = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(sandboxId);
        ArgumentNullException.ThrowIfNull(snapshot);
        ArgumentException.ThrowIfNullOrWhiteSpace(snapshot.Id, nameof(snapshot));

        return MutateStateAsync(
            state =>
            {
                List<SandboxProfile> sandboxes = [.. state.Sandboxes];
                int sandboxIndex = FindIndexById(sandboxes, sandboxId, static item => item.Id);
                if (sandboxIndex < 0)
                {
                    throw new KeyNotFoundException($"Sandbox profile '{sandboxId}' was not found.");
                }

                SandboxProfile sandbox = sandboxes[sandboxIndex];
                List<SnapshotRecord> snapshots = [.. sandbox.Snapshots];

                int existingSnapshotIndex = FindIndexById(snapshots, snapshot.Id, static item => item.Id);
                if (existingSnapshotIndex >= 0)
                {
                    snapshots[existingSnapshotIndex] = snapshot;
                }
                else
                {
                    snapshots.Add(snapshot);
                }

                sandboxes[sandboxIndex] = sandbox with
                {
                    Snapshots = snapshots,
                    ActiveVhdxPath = string.IsNullOrWhiteSpace(updatedActiveVhdxPath)
                        ? sandbox.ActiveVhdxPath
                        : updatedActiveVhdxPath,
                };

                return (state with { Sandboxes = sandboxes }, snapshot);
            },
            cancellationToken);
    }

    public Task<bool> DeleteSnapshotAsync(
        string sandboxId,
        string snapshotId,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(sandboxId);
        ArgumentException.ThrowIfNullOrWhiteSpace(snapshotId);

        return MutateStateAsync(
            state =>
            {
                List<SandboxProfile> sandboxes = [.. state.Sandboxes];
                int sandboxIndex = FindIndexById(sandboxes, sandboxId, static item => item.Id);
                if (sandboxIndex < 0)
                {
                    return (null, false);
                }

                SandboxProfile sandbox = sandboxes[sandboxIndex];
                List<SnapshotRecord> snapshots = [.. sandbox.Snapshots];
                int snapshotIndex = FindIndexById(snapshots, snapshotId, static item => item.Id);
                if (snapshotIndex < 0)
                {
                    return (null, false);
                }

                snapshots.RemoveAt(snapshotIndex);
                sandboxes[sandboxIndex] = sandbox with { Snapshots = snapshots };
                return (state with { Sandboxes = sandboxes }, true);
            },
            cancellationToken);
    }

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;
        _gate.Dispose();
    }

    private async Task<TResult> MutateStateAsync<TResult>(
        Func<SandvisorStateDocument, (SandvisorStateDocument? UpdatedState, TResult Result)> mutator,
        CancellationToken cancellationToken)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);

        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            SandvisorStateDocument state = await GetOrLoadUnlockedAsync(cancellationToken).ConfigureAwait(false);
            (SandvisorStateDocument? updatedState, TResult result) = mutator(state);
            if (updatedState is not null)
            {
                await SaveUnlockedAsync(updatedState, cancellationToken).ConfigureAwait(false);
            }

            return result;
        }
        finally
        {
            _gate.Release();
        }
    }

    private async Task<SandvisorStateDocument> GetOrLoadUnlockedAsync(CancellationToken cancellationToken)
    {
        if (_cachedState is not null)
        {
            return _cachedState;
        }

        EnsureDirectoryStructure();

        if (!File.Exists(StateFilePath))
        {
            SandvisorStateDocument initial = CreateDefaultStateDocument();
            _cachedState = initial;
            return initial;
        }

        SandvisorStateDocument? loaded;
        bool promoteLegacyClassicContextMenu = false;
        try
        {
            await using var stream = new FileStream(
                StateFilePath,
                FileMode.Open,
                FileAccess.Read,
                FileShare.Read,
                bufferSize: 4096,
                FileOptions.Asynchronous);

            loaded = await JsonSerializer.DeserializeAsync(
                stream,
                SandvisorStateJsonContext.Default.SandvisorStateDocument,
                cancellationToken).ConfigureAwait(false);

            if (loaded?.Settings is { ModernContextMenuInstalled: false })
            {
                promoteLegacyClassicContextMenu = await ShouldPromoteLegacyClassicContextMenuSettingAsync(
                    stream,
                    cancellationToken).ConfigureAwait(false);
            }
        }
        catch (JsonException)
        {
            RecoveredFromCorruptState = true;
            TryBackupCorruptStateFileBestEffort();
            SandvisorStateDocument recovered = CreateDefaultStateDocument();
            await SaveUnlockedAsync(recovered, cancellationToken).ConfigureAwait(false);
            return recovered;
        }

        if (loaded is null)
        {
            RecoveredFromCorruptState = true;
            TryBackupCorruptStateFileBestEffort();
            SandvisorStateDocument recovered = CreateDefaultStateDocument();
            await SaveUnlockedAsync(recovered, cancellationToken).ConfigureAwait(false);
            return recovered;
        }

        int loadedSchemaVersion = loaded.SchemaVersion;
        bool needsPersistMigration = false;

        if (loadedSchemaVersion < CurrentSchemaVersion)
        {
            TryBackupSchemaVersionBestEffort(loadedSchemaVersion);
            loaded = RunForwardMigrations(loaded);
            needsPersistMigration = true;
        }
        else if (loadedSchemaVersion > CurrentSchemaVersion)
        {
            // Preserve a safety backup of the newer schema file before any downgrade writes can occur.
            TryBackupSchemaVersionBestEffort(loadedSchemaVersion);
        }

        SandvisorStateDocument normalized = SandvisorStateNormalizer.NormalizeLoadedState(loaded, DataRootPath);

        if (promoteLegacyClassicContextMenu)
        {
            normalized = normalized with
            {
                Settings = normalized.Settings with { ModernContextMenuInstalled = true },
            };
            needsPersistMigration = true;
        }

        if (needsPersistMigration)
        {
            await SaveUnlockedAsync(normalized, cancellationToken).ConfigureAwait(false);
            return normalized;
        }

        _cachedState = normalized;
        return normalized;
    }

    private static async Task<bool> ShouldPromoteLegacyClassicContextMenuSettingAsync(
        Stream jsonStream,
        CancellationToken cancellationToken)
    {
        jsonStream.Position = 0;
        using JsonDocument doc = await JsonDocument.ParseAsync(jsonStream, cancellationToken: cancellationToken)
            .ConfigureAwait(false);
        if (doc.RootElement.ValueKind != JsonValueKind.Object)
        {
            return false;
        }

        if (!TryGetPropertyIgnoreCase(doc.RootElement, "settings", out JsonElement settingsElement)
            || settingsElement.ValueKind != JsonValueKind.Object)
        {
            return false;
        }

        bool classicInstalled = TryGetPropertyIgnoreCase(
                settingsElement,
                "classicContextMenuInstalled",
                out JsonElement classicElement)
            && classicElement.ValueKind == JsonValueKind.True;

        if (!classicInstalled)
        {
            return false;
        }

        return TryGetPropertyIgnoreCase(
                settingsElement,
                "modernContextMenuInstalled",
                out JsonElement modernElement)
            && modernElement.ValueKind == JsonValueKind.False;
    }

    private static bool TryGetPropertyIgnoreCase(
        JsonElement obj,
        string propertyName,
        out JsonElement value)
    {
        if (obj.TryGetProperty(propertyName, out value))
        {
            return true;
        }

        foreach (JsonProperty property in obj.EnumerateObject())
        {
            if (string.Equals(property.Name, propertyName, StringComparison.OrdinalIgnoreCase))
            {
                value = property.Value;
                return true;
            }
        }

        value = default;
        return false;
    }

    private static SandvisorStateDocument RunForwardMigrations(SandvisorStateDocument document)
    {
        SandvisorStateDocument current = document;

        // SchemaVersion < 4: GPU acceleration became opt-in (default Disabled) to restore fast CPU-only
        // background quick launch and .vmrs saved-state hibernation out of the box.
        // Preserve explicit SpecificDevice selections, convert retired MirrorAll -> Default (opt-in),
        // and reset implicit v1-v3 Default -> Disabled.
        if (current.SchemaVersion < 4)
        {
            SandvisorGlobalSettings? migratedSettings = current.Settings is not null
                ? current.Settings with { DefaultGpuMode = GpuMode.Disabled }
                : null;

            IReadOnlyList<SandboxProfile>? migratedSandboxes = current.Sandboxes;
            if (current.Sandboxes is { Count: > 0 })
            {
                List<SandboxProfile> updatedSandboxes = new(current.Sandboxes.Count);
                bool anySandboxChanged = false;

                for (int i = 0; i < current.Sandboxes.Count; i++)
                {
                    SandboxProfile? profile = current.Sandboxes[i];
                    if (profile is null)
                    {
                        updatedSandboxes.Add(null!);
                        continue;
                    }

                    if (profile.Gpu is null)
                    {
                        updatedSandboxes.Add(profile);
                        continue;
                    }

                    GpuSettings migratedGpu = profile.Gpu.Mode switch
                    {
                        GpuMode.Default => new GpuSettings(GpuMode.Disabled, DeviceInterfacePath: null),
                        GpuMode.MirrorAll => new GpuSettings(GpuMode.Default, DeviceInterfacePath: null),
                        GpuMode.SpecificDevice => new GpuSettings(
                            GpuMode.SpecificDevice,
                            string.IsNullOrWhiteSpace(profile.Gpu.DeviceInterfacePath)
                                ? null
                                : profile.Gpu.DeviceInterfacePath.Trim()),
                        _ => new GpuSettings(GpuMode.Disabled, DeviceInterfacePath: null),
                    };

                    if (migratedGpu != profile.Gpu)
                    {
                        updatedSandboxes.Add(profile with { Gpu = migratedGpu });
                        anySandboxChanged = true;
                    }
                    else
                    {
                        updatedSandboxes.Add(profile);
                    }
                }

                if (anySandboxChanged)
                {
                    migratedSandboxes = updatedSandboxes;
                }
            }

            current = current with
            {
                Settings = migratedSettings!,
                Sandboxes = migratedSandboxes!,
            };
        }

        // SchemaVersion < 5: move legacy machine-wide HomeSelectedSandboxId into per-user UserSettings[ownerSid]
        // and clear Settings.HomeSelectedSandboxId so non-admin users can clear their selection and admins do not
        // inherit another user's legacy Home selection.
        if (current.SchemaVersion < 5 && current.Settings is not null)
        {
            string? legacySelectedSandboxId = string.IsNullOrWhiteSpace(current.Settings.HomeSelectedSandboxId)
                ? null
                : current.Settings.HomeSelectedSandboxId.Trim();

            Dictionary<string, UserSettingsOverride>? migratedUserSettings = current.UserSettings;
            if (legacySelectedSandboxId is not null && current.Sandboxes is { Count: > 0 })
            {
                for (int i = 0; i < current.Sandboxes.Count; i++)
                {
                    SandboxProfile? sandbox = current.Sandboxes[i];
                    if (sandbox is not null
                        && string.Equals(sandbox.Id, legacySelectedSandboxId, StringComparison.OrdinalIgnoreCase)
                        && SandvisorStateNormalizer.TryNormalizeUserSid(sandbox.OwnerSid) is { } ownerSid)
                    {
                        migratedUserSettings = migratedUserSettings is not null
                            ? new Dictionary<string, UserSettingsOverride>(migratedUserSettings, StringComparer.OrdinalIgnoreCase)
                            : new Dictionary<string, UserSettingsOverride>(StringComparer.OrdinalIgnoreCase);

                        if (migratedUserSettings.TryGetValue(ownerSid, out UserSettingsOverride? existingOverride))
                        {
                            if (string.IsNullOrWhiteSpace(existingOverride.HomeSelectedSandboxId))
                            {
                                migratedUserSettings[ownerSid] = existingOverride with
                                {
                                    HomeSelectedSandboxId = legacySelectedSandboxId,
                                };
                            }
                        }
                        else
                        {
                            migratedUserSettings[ownerSid] = new UserSettingsOverride(
                                HomeSelectedSandboxId: legacySelectedSandboxId);
                        }

                        break;
                    }
                }
            }

            if (current.Settings.HomeSelectedSandboxId is not null || !ReferenceEquals(migratedUserSettings, current.UserSettings))
            {
                current = current with
                {
                    Settings = current.Settings with { HomeSelectedSandboxId = null },
                    UserSettings = migratedUserSettings,
                };
            }
        }

        return current with { SchemaVersion = CurrentSchemaVersion };
    }

    private void TryBackupSchemaVersionBestEffort(int schemaVersion)
    {
        string backupPath = string.Create(
            CultureInfo.InvariantCulture,
            $"{StateFilePath}.bak-v{schemaVersion}");

        if (File.Exists(backupPath))
        {
            return;
        }

        try
        {
            File.Copy(StateFilePath, backupPath, overwrite: false);
        }
        catch (IOException)
        {
            // Best-effort schema backup; proceed with load/migration.
        }
        catch (UnauthorizedAccessException)
        {
            // Best-effort schema backup; proceed with load/migration.
        }
    }

    private void TryBackupCorruptStateFileBestEffort()
    {
        if (!File.Exists(StateFilePath))
        {
            return;
        }

        string stamp = DateTimeOffset.UtcNow.ToString("yyyyMMdd-HHmmss", CultureInfo.InvariantCulture);
        string backupPath = $"{StateFilePath}.bak-{stamp}";
        if (File.Exists(backupPath))
        {
            backupPath = $"{backupPath}-{Guid.NewGuid().ToString("N")[..8]}";
        }

        try
        {
            File.Copy(StateFilePath, backupPath, overwrite: false);
        }
        catch (IOException)
        {
            // Best-effort backup of unreadable state file before recovery.
        }
        catch (UnauthorizedAccessException)
        {
            // Best-effort backup of unreadable state file before recovery.
        }
    }

    private async Task SaveUnlockedAsync(
        SandvisorStateDocument document,
        CancellationToken cancellationToken)
    {
        EnsureDirectoriesExist();
        string tempFilePath = StateFilePath + ".tmp";
        try
        {
            await using (var stream = new FileStream(
                tempFilePath,
                FileMode.Create,
                FileAccess.Write,
                FileShare.None,
                bufferSize: 4096,
                FileOptions.Asynchronous | FileOptions.WriteThrough))
            {
                await JsonSerializer.SerializeAsync(
                    stream,
                    document,
                    SandvisorStateJsonContext.Default.SandvisorStateDocument,
                    cancellationToken).ConfigureAwait(false);

                await stream.FlushAsync(cancellationToken).ConfigureAwait(false);
                stream.Flush(flushToDisk: true);
            }

            File.Move(tempFilePath, StateFilePath, overwrite: true);
            _cachedState = document;
        }
        catch
        {
            TryDeleteTempFileBestEffort(tempFilePath);
            throw;
        }
    }

    private SandvisorStateDocument CreateDefaultStateDocument() =>
        new(
            SchemaVersion: CurrentSchemaVersion,
            Settings: new SandvisorGlobalSettings(DataRootPath: DataRootPath),
            BaseImages: [],
            Templates: [],
            Sandboxes: []);

    private static int FindIndexById<T>(IReadOnlyList<T> items, string id, Func<T, string> idSelector)
    {
        for (int i = 0; i < items.Count; i++)
        {
            if (string.Equals(idSelector(items[i]), id, StringComparison.OrdinalIgnoreCase))
            {
                return i;
            }
        }

        return -1;
    }

    private static void TryDeleteTempFileBestEffort(string tempFilePath)
    {
        try
        {
            if (File.Exists(tempFilePath))
            {
                File.Delete(tempFilePath);
            }
        }
        catch (IOException)
        {
            // Preserve the original persistence exception if temporary file cleanup fails.
        }
        catch (UnauthorizedAccessException)
        {
            // Preserve the original persistence exception if temporary file cleanup fails.
        }
    }
}
