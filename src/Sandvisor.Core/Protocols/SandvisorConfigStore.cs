using System.Globalization;
using System.Security.Principal;
using System.Text.Json;
using Sandvisor.Core.Interop;
using Sandvisor.Core.Models;
using Sandvisor.Core.Networking;
using Sandvisor.Core.Shell;

namespace Sandvisor.Core.Protocols;

public sealed class SandvisorConfigStore : IDisposable
{
    public const int CurrentSchemaVersion = 5;
    public const int MaxUserSettingsEntries = 64;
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
        if (PipeSecurityHelper.IsCurrentProcessElevatedAdmin())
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
        CancellationToken cancellationToken = default)
    {
        return UpdateAdminSettingsAsync(callerSid: null, settings, cancellationToken);
    }

    public bool RecoveredFromCorruptState { get; private set; }

    public async Task<SandvisorGlobalSettings> UpdateAdminSettingsAsync(
        string? callerSid,
        SandvisorGlobalSettings settings,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(settings);
        ArgumentException.ThrowIfNullOrWhiteSpace(settings.DataRootPath, nameof(settings));
        ObjectDisposedException.ThrowIf(_disposed, this);

        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            SandvisorStateDocument state = await GetOrLoadUnlockedAsync(cancellationToken).ConfigureAwait(false);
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

            SandvisorGlobalSettings normalized = NormalizeSettings(settings with
            {
                DataRootPath = resolvedDataRoot,
                HomeSelectedSandboxId = null,
            });

            EnsureDirectoryStructure(
                normalized.DataRootPath,
                takeOwnershipIfExistingRealDirectory: dataRootChanged);

            Dictionary<string, UserSettingsOverride>? updatedUserSettings = state.UserSettings is not null
                ? new Dictionary<string, UserSettingsOverride>(state.UserSettings, StringComparer.OrdinalIgnoreCase)
                : null;

            string? normalizedSid = TryNormalizeUserSid(callerSid);
            if (normalizedSid is not null)
            {
                // Admin update sets machine-wide settings, clears overlapping admin overrides,
                // and keeps HomeSelectedSandboxId isolated strictly in UserSettings[adminSid].
                if (!string.IsNullOrWhiteSpace(selectedSandboxId))
                {
                    updatedUserSettings ??= new Dictionary<string, UserSettingsOverride>(StringComparer.OrdinalIgnoreCase);
                    if (!updatedUserSettings.ContainsKey(normalizedSid) && updatedUserSettings.Count >= MaxUserSettingsEntries)
                    {
                        throw new InvalidOperationException(
                            $"Maximum per-user settings capacity ({MaxUserSettingsEntries} users) has been reached.");
                    }

                    updatedUserSettings[normalizedSid] = new UserSettingsOverride(HomeSelectedSandboxId: selectedSandboxId);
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
            await SaveUnlockedAsync(updated, cancellationToken).ConfigureAwait(false);
            return updated.GetEffectiveSettingsForUser(normalizedSid);
        }
        finally
        {
            _gate.Release();
        }
    }

    public async Task<SandvisorGlobalSettings> UpdateUserSettingsAsync(
        string callerSid,
        SandvisorGlobalSettings incomingSettings,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(callerSid);
        ArgumentNullException.ThrowIfNull(incomingSettings);
        ObjectDisposedException.ThrowIf(_disposed, this);

        string normalizedSid = TryNormalizeUserSid(callerSid)
            ?? throw new ArgumentException($"Caller SID '{callerSid}' is not a valid Windows SID.", nameof(callerSid));

        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            SandvisorStateDocument state = await GetOrLoadUnlockedAsync(cancellationToken).ConfigureAwait(false);
            SandvisorGlobalSettings normalizedIncoming = NormalizeSettings(incomingSettings with
            {
                DataRootPath = state.Settings.DataRootPath,
            });

            UserSettingsOverride diff = BuildUserSettingsOverrideDiff(state.Settings, normalizedIncoming);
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
            await SaveUnlockedAsync(updated, cancellationToken).ConfigureAwait(false);
            return updated.GetEffectiveSettingsForUser(normalizedSid);
        }
        finally
        {
            _gate.Release();
        }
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
        for (int i = 0; i < state.BaseImages.Count; i++)
        {
            if (string.Equals(state.BaseImages[i].Id, baseImageId, StringComparison.OrdinalIgnoreCase))
            {
                return state.BaseImages[i];
            }
        }

        return null;
    }

    public async Task<BaseImageRecord> UpsertBaseImageAsync(
        BaseImageRecord baseImage,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(baseImage);
        ArgumentException.ThrowIfNullOrWhiteSpace(baseImage.Id, nameof(baseImage));
        ObjectDisposedException.ThrowIf(_disposed, this);

        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            SandvisorStateDocument state = await GetOrLoadUnlockedAsync(cancellationToken).ConfigureAwait(false);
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

            SandvisorStateDocument updated = state with { BaseImages = baseImages };
            await SaveUnlockedAsync(updated, cancellationToken).ConfigureAwait(false);
            return baseImage;
        }
        finally
        {
            _gate.Release();
        }
    }

    public async Task<BaseImageRecord?> TryUpdateBaseImageAsync(
        string baseImageId,
        Func<BaseImageRecord, BaseImageRecord> updater,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(baseImageId);
        ArgumentNullException.ThrowIfNull(updater);
        ObjectDisposedException.ThrowIf(_disposed, this);

        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            SandvisorStateDocument state = await GetOrLoadUnlockedAsync(cancellationToken).ConfigureAwait(false);
            List<BaseImageRecord> baseImages = [.. state.BaseImages];

            int index = FindIndexById(baseImages, baseImageId, static item => item.Id);
            if (index < 0)
            {
                return null;
            }

            BaseImageRecord updatedBaseImage = updater(baseImages[index])
                ?? throw new InvalidOperationException("Base image updater delegate returned null.");

            if (!Equals(baseImages[index], updatedBaseImage))
            {
                baseImages[index] = updatedBaseImage;
                SandvisorStateDocument updated = state with { BaseImages = baseImages };
                await SaveUnlockedAsync(updated, cancellationToken).ConfigureAwait(false);
            }

            return updatedBaseImage;
        }
        finally
        {
            _gate.Release();
        }
    }

    public async Task<bool> DeleteBaseImageAsync(
        string baseImageId,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(baseImageId);
        ObjectDisposedException.ThrowIf(_disposed, this);

        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            SandvisorStateDocument state = await GetOrLoadUnlockedAsync(cancellationToken).ConfigureAwait(false);
            List<BaseImageRecord> baseImages = [.. state.BaseImages];

            int index = FindIndexById(baseImages, baseImageId, static item => item.Id);
            if (index < 0)
            {
                return false;
            }

            baseImages.RemoveAt(index);
            SandvisorStateDocument updated = state with { BaseImages = baseImages };
            await SaveUnlockedAsync(updated, cancellationToken).ConfigureAwait(false);
            return true;
        }
        finally
        {
            _gate.Release();
        }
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
        for (int i = 0; i < state.Templates.Count; i++)
        {
            if (string.Equals(state.Templates[i].Id, templateId, StringComparison.OrdinalIgnoreCase))
            {
                return state.Templates[i];
            }
        }

        return null;
    }

    public async Task<SoftwareTemplateRecord> UpsertTemplateAsync(
        SoftwareTemplateRecord template,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(template);
        ArgumentException.ThrowIfNullOrWhiteSpace(template.Id, nameof(template));
        ObjectDisposedException.ThrowIf(_disposed, this);

        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            SandvisorStateDocument state = await GetOrLoadUnlockedAsync(cancellationToken).ConfigureAwait(false);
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

            SandvisorStateDocument updated = state with { Templates = templates };
            await SaveUnlockedAsync(updated, cancellationToken).ConfigureAwait(false);
            return template;
        }
        finally
        {
            _gate.Release();
        }
    }

    public async Task<SoftwareTemplateRecord?> UpdateTemplateAsync(
        string templateId,
        Func<SoftwareTemplateRecord, SoftwareTemplateRecord> updater,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(templateId);
        ArgumentNullException.ThrowIfNull(updater);
        ObjectDisposedException.ThrowIf(_disposed, this);

        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            SandvisorStateDocument state = await GetOrLoadUnlockedAsync(cancellationToken).ConfigureAwait(false);
            List<SoftwareTemplateRecord> templates = [.. state.Templates];
            int index = FindIndexById(templates, templateId, static item => item.Id);
            if (index < 0)
            {
                return null;
            }

            SoftwareTemplateRecord updatedTemplate = updater(templates[index]);
            templates[index] = updatedTemplate;
            SandvisorStateDocument updated = state with { Templates = templates };
            await SaveUnlockedAsync(updated, cancellationToken).ConfigureAwait(false);
            return updatedTemplate;
        }
        finally
        {
            _gate.Release();
        }
    }

    public async Task<bool> DeleteTemplateAsync(
        string templateId,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(templateId);
        ObjectDisposedException.ThrowIf(_disposed, this);

        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            SandvisorStateDocument state = await GetOrLoadUnlockedAsync(cancellationToken).ConfigureAwait(false);
            List<SoftwareTemplateRecord> templates = [.. state.Templates];

            int index = FindIndexById(templates, templateId, static item => item.Id);
            if (index < 0)
            {
                return false;
            }

            templates.RemoveAt(index);

            SandvisorGlobalSettings settings = string.Equals(
                state.Settings.DefaultTemplateId,
                templateId,
                StringComparison.OrdinalIgnoreCase)
                ? state.Settings with { DefaultTemplateId = null }
                : state.Settings;

            Dictionary<string, UserSettingsOverride>? updatedUserSettings = ClearDeletedTemplateFromUserSettings(
                state.UserSettings,
                templateId);

            SandvisorStateDocument updated = state with
            {
                Settings = settings,
                Templates = templates,
                UserSettings = updatedUserSettings,
            };

            await SaveUnlockedAsync(updated, cancellationToken).ConfigureAwait(false);
            return true;
        }
        finally
        {
            _gate.Release();
        }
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
        for (int i = 0; i < state.Sandboxes.Count; i++)
        {
            if (string.Equals(state.Sandboxes[i].Id, sandboxId, StringComparison.OrdinalIgnoreCase))
            {
                return state.Sandboxes[i];
            }
        }

        return null;
    }

    public async Task<SandboxProfile> UpsertSandboxAsync(
        SandboxProfile sandbox,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(sandbox);
        ArgumentException.ThrowIfNullOrWhiteSpace(sandbox.Id, nameof(sandbox));
        ObjectDisposedException.ThrowIf(_disposed, this);

        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            SandvisorStateDocument state = await GetOrLoadUnlockedAsync(cancellationToken).ConfigureAwait(false);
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

            SandvisorStateDocument updated = state with { Sandboxes = sandboxes };
            await SaveUnlockedAsync(updated, cancellationToken).ConfigureAwait(false);
            return sandbox;
        }
        finally
        {
            _gate.Release();
        }
    }

    public async Task<SandboxProfile> UpdateSandboxAsync(
        string sandboxId,
        Func<SandboxProfile, SandboxProfile> updater,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(sandboxId);
        ArgumentNullException.ThrowIfNull(updater);
        ObjectDisposedException.ThrowIf(_disposed, this);

        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            SandvisorStateDocument state = await GetOrLoadUnlockedAsync(cancellationToken).ConfigureAwait(false);
            List<SandboxProfile> sandboxes = [.. state.Sandboxes];

            int index = FindIndexById(sandboxes, sandboxId, static item => item.Id);
            if (index < 0)
            {
                throw new KeyNotFoundException($"Sandbox profile '{sandboxId}' was not found.");
            }

            SandboxProfile updatedSandbox = updater(sandboxes[index])
                ?? throw new InvalidOperationException("Sandbox updater delegate returned null.");

            sandboxes[index] = updatedSandbox;
            SandvisorStateDocument updated = state with { Sandboxes = sandboxes };
            await SaveUnlockedAsync(updated, cancellationToken).ConfigureAwait(false);
            return updatedSandbox;
        }
        finally
        {
            _gate.Release();
        }
    }

    public async Task<bool> DeleteSandboxAsync(
        string sandboxId,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(sandboxId);
        ObjectDisposedException.ThrowIf(_disposed, this);

        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            SandvisorStateDocument state = await GetOrLoadUnlockedAsync(cancellationToken).ConfigureAwait(false);
            List<SandboxProfile> sandboxes = [.. state.Sandboxes];

            int index = FindIndexById(sandboxes, sandboxId, static item => item.Id);
            if (index < 0)
            {
                return false;
            }

            sandboxes.RemoveAt(index);

            SandvisorGlobalSettings settings = string.Equals(
                state.Settings.HomeSelectedSandboxId,
                sandboxId,
                StringComparison.OrdinalIgnoreCase)
                ? state.Settings with { HomeSelectedSandboxId = null }
                : state.Settings;

            Dictionary<string, UserSettingsOverride>? updatedUserSettings = ClearDeletedSandboxFromUserSettings(
                state.UserSettings,
                sandboxId);

            SandvisorStateDocument updated = state with
            {
                Settings = settings,
                Sandboxes = sandboxes,
                UserSettings = updatedUserSettings,
            };
            await SaveUnlockedAsync(updated, cancellationToken).ConfigureAwait(false);
            return true;
        }
        finally
        {
            _gate.Release();
        }
    }

    public async Task<int> BackfillMissingSandboxOwnersAsync(
        string defaultOwnerSid,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(defaultOwnerSid);
        ObjectDisposedException.ThrowIf(_disposed, this);

        string normalizedSid = defaultOwnerSid.Trim();

        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            SandvisorStateDocument state = await GetOrLoadUnlockedAsync(cancellationToken).ConfigureAwait(false);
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

            if (updatedCount > 0 && updatedSandboxes is not null)
            {
                SandvisorStateDocument updated = state with { Sandboxes = updatedSandboxes };
                await SaveUnlockedAsync(updated, cancellationToken).ConfigureAwait(false);
            }

            return updatedCount;
        }
        finally
        {
            _gate.Release();
        }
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

        for (int i = 0; i < sandbox.Snapshots.Count; i++)
        {
            if (string.Equals(sandbox.Snapshots[i].Id, snapshotId, StringComparison.OrdinalIgnoreCase))
            {
                return sandbox.Snapshots[i];
            }
        }

        return null;
    }

    public async Task<SnapshotRecord> AddSnapshotAsync(
        string sandboxId,
        SnapshotRecord snapshot,
        string? updatedActiveVhdxPath = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(sandboxId);
        ArgumentNullException.ThrowIfNull(snapshot);
        ArgumentException.ThrowIfNullOrWhiteSpace(snapshot.Id, nameof(snapshot));
        ObjectDisposedException.ThrowIf(_disposed, this);

        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            SandvisorStateDocument state = await GetOrLoadUnlockedAsync(cancellationToken).ConfigureAwait(false);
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

            SandvisorStateDocument updated = state with { Sandboxes = sandboxes };
            await SaveUnlockedAsync(updated, cancellationToken).ConfigureAwait(false);
            return snapshot;
        }
        finally
        {
            _gate.Release();
        }
    }

    public async Task<bool> DeleteSnapshotAsync(
        string sandboxId,
        string snapshotId,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(sandboxId);
        ArgumentException.ThrowIfNullOrWhiteSpace(snapshotId);
        ObjectDisposedException.ThrowIf(_disposed, this);

        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            SandvisorStateDocument state = await GetOrLoadUnlockedAsync(cancellationToken).ConfigureAwait(false);
            List<SandboxProfile> sandboxes = [.. state.Sandboxes];

            int sandboxIndex = FindIndexById(sandboxes, sandboxId, static item => item.Id);
            if (sandboxIndex < 0)
            {
                return false;
            }

            SandboxProfile sandbox = sandboxes[sandboxIndex];
            List<SnapshotRecord> snapshots = [.. sandbox.Snapshots];

            int snapshotIndex = FindIndexById(snapshots, snapshotId, static item => item.Id);
            if (snapshotIndex < 0)
            {
                return false;
            }

            snapshots.RemoveAt(snapshotIndex);
            sandboxes[sandboxIndex] = sandbox with { Snapshots = snapshots };

            SandvisorStateDocument updated = state with { Sandboxes = sandboxes };
            await SaveUnlockedAsync(updated, cancellationToken).ConfigureAwait(false);
            return true;
        }
        finally
        {
            _gate.Release();
        }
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

        SandvisorStateDocument normalized = NormalizeLoadedState(loaded);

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
                        && TryNormalizeUserSid(sandbox.OwnerSid) is { } ownerSid)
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

    private SandvisorStateDocument NormalizeLoadedState(SandvisorStateDocument loaded)
    {
        SandvisorGlobalSettings normalizedSettings = NormalizeSettings(loaded.Settings);
        IReadOnlyList<BaseImageRecord> normalizedBaseImages = NormalizeBaseImages(loaded.BaseImages);
        IReadOnlyList<SoftwareTemplateRecord> normalizedTemplates = NormalizeTemplates(loaded.Templates);
        IReadOnlyList<SandboxProfile> normalizedSandboxes = NormalizeSandboxes(loaded.Sandboxes, normalizedSettings);
        Dictionary<string, UserSettingsOverride>? normalizedUserSettings = NormalizeUserSettings(loaded.UserSettings);

        if (ReferenceEquals(normalizedSettings, loaded.Settings)
            && ReferenceEquals(normalizedBaseImages, loaded.BaseImages)
            && ReferenceEquals(normalizedTemplates, loaded.Templates)
            && ReferenceEquals(normalizedSandboxes, loaded.Sandboxes)
            && ReferenceEquals(normalizedUserSettings, loaded.UserSettings))
        {
            return loaded;
        }

        return loaded with
        {
            Settings = normalizedSettings,
            BaseImages = normalizedBaseImages,
            Templates = normalizedTemplates,
            Sandboxes = normalizedSandboxes,
            UserSettings = normalizedUserSettings,
        };
    }

    private SandvisorGlobalSettings NormalizeSettings(SandvisorGlobalSettings? settings)
    {
        if (settings is null)
        {
            return new SandvisorGlobalSettings(DataRootPath: DataRootPath);
        }

        string resolvedDataRoot = string.IsNullOrWhiteSpace(settings.DataRootPath)
            ? DataRootPath
            : settings.DataRootPath;
        string resolvedAccent = NormalizeBorderAccentHex(settings.DefaultBorderAccentHex);
        string resolvedUiLanguage = NormalizeUiLanguage(settings.UiLanguage);
        string resolvedUiTheme = NormalizeUiTheme(settings.UiTheme);
        string resolvedDropLocation = NormalizeDropLocation(settings.DefaultDropLocation);
        string resolvedToastPosition = NormalizeToastPosition(settings.ToastPosition);
        string resolvedLogLevel = NormalizeLogLevel(settings.LogLevel);
        int resolvedGraceSeconds = Math.Clamp(settings.ProcessExitGracePeriodSeconds, 0, 3600);
        int resolvedDefaultCpu = settings.DefaultProcessorCount <= 0
            ? 4
            : Math.Clamp(settings.DefaultProcessorCount, 1, 256);
        int resolvedDefaultMemoryMb = settings.DefaultMemoryLimitMb <= 0
            ? 4096
            : Math.Clamp(settings.DefaultMemoryLimitMb, 1024, 65536);
        int resolvedTemplateCpu = settings.TemplateProcessorCount <= 0
            ? 4
            : Math.Clamp(settings.TemplateProcessorCount, 1, 256);
        int resolvedTemplateMemoryMb = settings.TemplateMemoryLimitMb <= 0
            ? 4096
            : Math.Clamp(settings.TemplateMemoryLimitMb, 1024, 65536);
        int resolvedMaxTelemetryMb = settings.MaxTelemetryStorageMb <= 0
            ? 1024
            : Math.Clamp(settings.MaxTelemetryStorageMb, 64, 16384);
        int resolvedMaxActivityMb = settings.MaxActivityStorageMb <= 0
            ? 1024
            : Math.Clamp(settings.MaxActivityStorageMb, 64, 16384);
        GpuMode resolvedDefaultGpuMode = settings.DefaultGpuMode == GpuMode.MirrorAll
            ? GpuMode.Default
            : settings.DefaultGpuMode;
        string resolvedHomeTargetMode = NormalizeHomeTargetMode(settings.HomeTargetMode);
        string? resolvedHomeSelectedSandboxId = string.IsNullOrWhiteSpace(settings.HomeSelectedSandboxId)
            ? null
            : settings.HomeSelectedSandboxId.Trim();
        FileDeliveryMode resolvedHomeFileDeliveryMode = settings.HomeFileDeliveryMode == FileDeliveryMode.MapReadWrite
            ? FileDeliveryMode.Auto
            : settings.HomeFileDeliveryMode;
        NetworkProfileConfig? resolvedDefaultCustomNetwork = settings.DefaultCustomNetworkProfile is null
            ? null
            : WfpIsolationManager.SanitizeNetworkProfileForLoad(settings.DefaultCustomNetworkProfile);
        NetworkProfileConfig? resolvedTemplateCustomNetwork = settings.TemplateCustomNetworkProfile is null
            ? null
            : WfpIsolationManager.SanitizeNetworkProfileForLoad(settings.TemplateCustomNetworkProfile);

        if (ReferenceEquals(resolvedDataRoot, settings.DataRootPath)
            && string.Equals(resolvedAccent, settings.DefaultBorderAccentHex, StringComparison.Ordinal)
            && string.Equals(resolvedUiLanguage, settings.UiLanguage, StringComparison.Ordinal)
            && string.Equals(resolvedUiTheme, settings.UiTheme, StringComparison.Ordinal)
            && string.Equals(resolvedDropLocation, settings.DefaultDropLocation, StringComparison.Ordinal)
            && string.Equals(resolvedToastPosition, settings.ToastPosition, StringComparison.Ordinal)
            && string.Equals(resolvedLogLevel, settings.LogLevel, StringComparison.Ordinal)
            && resolvedGraceSeconds == settings.ProcessExitGracePeriodSeconds
            && resolvedDefaultCpu == settings.DefaultProcessorCount
            && resolvedDefaultMemoryMb == settings.DefaultMemoryLimitMb
            && resolvedDefaultGpuMode == settings.DefaultGpuMode
            && resolvedTemplateCpu == settings.TemplateProcessorCount
            && resolvedTemplateMemoryMb == settings.TemplateMemoryLimitMb
            && resolvedMaxTelemetryMb == settings.MaxTelemetryStorageMb
            && resolvedMaxActivityMb == settings.MaxActivityStorageMb
            && (settings.EnableBehaviorMonitoring || !settings.EnableApiHooking)
            && string.Equals(resolvedHomeTargetMode, settings.HomeTargetMode, StringComparison.Ordinal)
            && string.Equals(resolvedHomeSelectedSandboxId, settings.HomeSelectedSandboxId, StringComparison.Ordinal)
            && resolvedHomeFileDeliveryMode == settings.HomeFileDeliveryMode
            && ReferenceEquals(resolvedDefaultCustomNetwork, settings.DefaultCustomNetworkProfile)
            && ReferenceEquals(resolvedTemplateCustomNetwork, settings.TemplateCustomNetworkProfile))
        {
            return settings;
        }

        return settings with
        {
            DataRootPath = resolvedDataRoot,
            DefaultBorderAccentHex = resolvedAccent,
            UiLanguage = resolvedUiLanguage,
            UiTheme = resolvedUiTheme,
            DefaultDropLocation = resolvedDropLocation,
            ToastPosition = resolvedToastPosition,
            LogLevel = resolvedLogLevel,
            ProcessExitGracePeriodSeconds = resolvedGraceSeconds,
            DefaultProcessorCount = resolvedDefaultCpu,
            DefaultMemoryLimitMb = resolvedDefaultMemoryMb,
            DefaultGpuMode = resolvedDefaultGpuMode,
            TemplateProcessorCount = resolvedTemplateCpu,
            TemplateMemoryLimitMb = resolvedTemplateMemoryMb,
            MaxTelemetryStorageMb = resolvedMaxTelemetryMb,
            MaxActivityStorageMb = resolvedMaxActivityMb,
            EnableApiHooking = settings.EnableBehaviorMonitoring && settings.EnableApiHooking,
            HomeTargetMode = resolvedHomeTargetMode,
            HomeSelectedSandboxId = resolvedHomeSelectedSandboxId,
            HomeFileDeliveryMode = resolvedHomeFileDeliveryMode,
            DefaultCustomNetworkProfile = resolvedDefaultCustomNetwork,
            TemplateCustomNetworkProfile = resolvedTemplateCustomNetwork,
        };
    }

    private static Dictionary<string, UserSettingsOverride>? NormalizeUserSettings(
        Dictionary<string, UserSettingsOverride>? rawMap)
    {
        if (rawMap is null || rawMap.Count == 0)
        {
            return null;
        }

        var normalized = new Dictionary<string, UserSettingsOverride>(StringComparer.OrdinalIgnoreCase);
        bool changed = rawMap.Comparer != StringComparer.OrdinalIgnoreCase;

        foreach (KeyValuePair<string, UserSettingsOverride> pair in rawMap)
        {
            if (normalized.Count >= MaxUserSettingsEntries)
            {
                changed = true;
                break;
            }

            string? validSid = TryNormalizeUserSid(pair.Key);
            if (validSid is null || pair.Value is null)
            {
                changed = true;
                continue;
            }

            if (!string.Equals(validSid, pair.Key, StringComparison.Ordinal))
            {
                changed = true;
            }

            UserSettingsOverride cleaned = NormalizeUserSettingsOverride(pair.Value);
            if (cleaned.IsEmpty())
            {
                changed = true;
                continue;
            }

            if (!ReferenceEquals(cleaned, pair.Value))
            {
                changed = true;
            }

            normalized[validSid] = cleaned;
        }

        if (normalized.Count == 0)
        {
            return null;
        }

        return changed ? normalized : rawMap;
    }

    private static UserSettingsOverride NormalizeUserSettingsOverride(UserSettingsOverride ov)
    {
        string? defaultTemplateId = ov.ClearDefaultTemplateId == true
            ? null
            : (string.IsNullOrWhiteSpace(ov.DefaultTemplateId) ? null : ov.DefaultTemplateId.Trim());
        bool? clearDefaultTemplateId = ov.ClearDefaultTemplateId == true ? true : null;
        string? borderAccentHex = ov.DefaultBorderAccentHex is null
            ? null
            : NormalizeBorderAccentHex(ov.DefaultBorderAccentHex);
        int? graceSeconds = ov.ProcessExitGracePeriodSeconds.HasValue
            ? Math.Clamp(ov.ProcessExitGracePeriodSeconds.Value, 0, 3600)
            : null;
        string? uiLanguage = ov.UiLanguage is null ? null : NormalizeUiLanguage(ov.UiLanguage);
        string? uiTheme = ov.UiTheme is null ? null : NormalizeUiTheme(ov.UiTheme);
        int? defaultCpu = ov.DefaultProcessorCount.HasValue
            ? Math.Clamp(ov.DefaultProcessorCount.Value, 1, 256)
            : null;
        int? defaultMem = ov.DefaultMemoryLimitMb.HasValue
            ? Math.Clamp(ov.DefaultMemoryLimitMb.Value, 1024, 65536)
            : null;
        GpuMode? defaultGpu = ov.DefaultGpuMode == GpuMode.MirrorAll
            ? GpuMode.Default
            : ov.DefaultGpuMode;
        string? dropLocation = ov.DefaultDropLocation is null
            ? null
            : NormalizeDropLocation(ov.DefaultDropLocation);
        bool? clearDefaultCustomNetwork = ov.ClearDefaultCustomNetworkProfile == true ? true : null;
        NetworkProfileConfig? customNet = clearDefaultCustomNetwork == true
            ? null
            : (ov.DefaultCustomNetworkProfile is null
                ? null
                : WfpIsolationManager.SanitizeNetworkProfileForLoad(ov.DefaultCustomNetworkProfile));
        string? toastPosition = ov.ToastPosition is null
            ? null
            : NormalizeToastPosition(ov.ToastPosition);
        string? homeTargetMode = ov.HomeTargetMode is null
            ? null
            : NormalizeHomeTargetMode(ov.HomeTargetMode);
        string? homeSelectedSandboxId = string.IsNullOrWhiteSpace(ov.HomeSelectedSandboxId)
            ? null
            : ov.HomeSelectedSandboxId.Trim();
        FileDeliveryMode? homeFileDelivery = ov.HomeFileDeliveryMode == FileDeliveryMode.MapReadWrite
            ? FileDeliveryMode.Auto
            : ov.HomeFileDeliveryMode;

        if (string.Equals(defaultTemplateId, ov.DefaultTemplateId, StringComparison.Ordinal)
            && clearDefaultTemplateId == ov.ClearDefaultTemplateId
            && string.Equals(borderAccentHex, ov.DefaultBorderAccentHex, StringComparison.Ordinal)
            && graceSeconds == ov.ProcessExitGracePeriodSeconds
            && string.Equals(uiLanguage, ov.UiLanguage, StringComparison.Ordinal)
            && string.Equals(uiTheme, ov.UiTheme, StringComparison.Ordinal)
            && defaultCpu == ov.DefaultProcessorCount
            && defaultMem == ov.DefaultMemoryLimitMb
            && defaultGpu == ov.DefaultGpuMode
            && string.Equals(dropLocation, ov.DefaultDropLocation, StringComparison.Ordinal)
            && ReferenceEquals(customNet, ov.DefaultCustomNetworkProfile)
            && clearDefaultCustomNetwork == ov.ClearDefaultCustomNetworkProfile
            && string.Equals(toastPosition, ov.ToastPosition, StringComparison.Ordinal)
            && string.Equals(homeTargetMode, ov.HomeTargetMode, StringComparison.Ordinal)
            && string.Equals(homeSelectedSandboxId, ov.HomeSelectedSandboxId, StringComparison.Ordinal)
            && homeFileDelivery == ov.HomeFileDeliveryMode)
        {
            return ov;
        }

        return ov with
        {
            DefaultTemplateId = defaultTemplateId,
            ClearDefaultTemplateId = clearDefaultTemplateId,
            DefaultBorderAccentHex = borderAccentHex,
            ProcessExitGracePeriodSeconds = graceSeconds,
            UiLanguage = uiLanguage,
            UiTheme = uiTheme,
            DefaultProcessorCount = defaultCpu,
            DefaultMemoryLimitMb = defaultMem,
            DefaultGpuMode = defaultGpu,
            DefaultDropLocation = dropLocation,
            DefaultCustomNetworkProfile = customNet,
            ClearDefaultCustomNetworkProfile = clearDefaultCustomNetwork,
            ToastPosition = toastPosition,
            HomeTargetMode = homeTargetMode,
            HomeSelectedSandboxId = homeSelectedSandboxId,
            HomeFileDeliveryMode = homeFileDelivery,
        };
    }

    private static UserSettingsOverride BuildUserSettingsOverrideDiff(
        SandvisorGlobalSettings machineBase,
        SandvisorGlobalSettings incoming)
    {
        string? baseTemplateId = string.IsNullOrWhiteSpace(machineBase.DefaultTemplateId)
            ? null
            : machineBase.DefaultTemplateId.Trim();
        string? incomingTemplateId = string.IsNullOrWhiteSpace(incoming.DefaultTemplateId)
            ? null
            : incoming.DefaultTemplateId.Trim();

        string? overrideTemplateId = null;
        bool? clearDefaultTemplateId = null;
        if (!string.Equals(baseTemplateId, incomingTemplateId, StringComparison.OrdinalIgnoreCase))
        {
            if (incomingTemplateId is null)
            {
                clearDefaultTemplateId = true;
            }
            else
            {
                overrideTemplateId = incomingTemplateId;
            }
        }

        NetworkProfileConfig? overrideCustomNetwork = null;
        bool? clearDefaultCustomNetwork = null;
        if (!AreNetworkProfilesEquivalent(machineBase.DefaultCustomNetworkProfile, incoming.DefaultCustomNetworkProfile))
        {
            if (incoming.DefaultCustomNetworkProfile is null)
            {
                clearDefaultCustomNetwork = true;
            }
            else
            {
                overrideCustomNetwork = incoming.DefaultCustomNetworkProfile;
            }
        }

        return new UserSettingsOverride(
            DefaultTemplateId: overrideTemplateId,
            ClearDefaultTemplateId: clearDefaultTemplateId,
            DefaultLifecycleMode: incoming.DefaultLifecycleMode != machineBase.DefaultLifecycleMode
                ? incoming.DefaultLifecycleMode
                : null,
            DefaultNetworkMode: incoming.DefaultNetworkMode != machineBase.DefaultNetworkMode
                ? incoming.DefaultNetworkMode
                : null,
            DefaultBorderAccentHex: !string.Equals(incoming.DefaultBorderAccentHex, machineBase.DefaultBorderAccentHex, StringComparison.OrdinalIgnoreCase)
                ? incoming.DefaultBorderAccentHex
                : null,
            ModernContextMenuInstalled: incoming.ModernContextMenuInstalled != machineBase.ModernContextMenuInstalled
                ? incoming.ModernContextMenuInstalled
                : null,
            ProcessExitGracePeriodSeconds: incoming.ProcessExitGracePeriodSeconds != machineBase.ProcessExitGracePeriodSeconds
                ? incoming.ProcessExitGracePeriodSeconds
                : null,
            UiLanguage: !string.Equals(incoming.UiLanguage, machineBase.UiLanguage, StringComparison.OrdinalIgnoreCase)
                ? incoming.UiLanguage
                : null,
            UiTheme: !string.Equals(incoming.UiTheme, machineBase.UiTheme, StringComparison.OrdinalIgnoreCase)
                ? incoming.UiTheme
                : null,
            DefaultProcessorCount: incoming.DefaultProcessorCount != machineBase.DefaultProcessorCount
                ? incoming.DefaultProcessorCount
                : null,
            DefaultMemoryLimitMb: incoming.DefaultMemoryLimitMb != machineBase.DefaultMemoryLimitMb
                ? incoming.DefaultMemoryLimitMb
                : null,
            DefaultGpuMode: incoming.DefaultGpuMode != machineBase.DefaultGpuMode
                ? incoming.DefaultGpuMode
                : null,
            DefaultClipboardMode: incoming.DefaultClipboardMode != machineBase.DefaultClipboardMode
                ? incoming.DefaultClipboardMode
                : null,
            OnboardingCompleted: incoming.OnboardingCompleted != machineBase.OnboardingCompleted
                ? incoming.OnboardingCompleted
                : null,
            DefaultDropLocation: !string.Equals(incoming.DefaultDropLocation, machineBase.DefaultDropLocation, StringComparison.OrdinalIgnoreCase)
                ? incoming.DefaultDropLocation
                : null,
            DefaultCustomNetworkProfile: overrideCustomNetwork,
            ClearDefaultCustomNetworkProfile: clearDefaultCustomNetwork,
            ToastPosition: !string.Equals(incoming.ToastPosition, machineBase.ToastPosition, StringComparison.OrdinalIgnoreCase)
                ? incoming.ToastPosition
                : null,
            EnableAnimations: incoming.EnableAnimations != machineBase.EnableAnimations
                ? incoming.EnableAnimations
                : null,
            HomeTargetMode: !string.Equals(incoming.HomeTargetMode, machineBase.HomeTargetMode, StringComparison.OrdinalIgnoreCase)
                ? incoming.HomeTargetMode
                : null,
            HomeSelectedSandboxId: string.IsNullOrWhiteSpace(incoming.HomeSelectedSandboxId)
                ? null
                : incoming.HomeSelectedSandboxId.Trim(),
            EnableSidebarMica: incoming.EnableSidebarMica != machineBase.EnableSidebarMica
                ? incoming.EnableSidebarMica
                : null,
            HomeFileDeliveryMode: incoming.HomeFileDeliveryMode != machineBase.HomeFileDeliveryMode
                ? incoming.HomeFileDeliveryMode
                : null);
    }

    private static bool AreNetworkProfilesEquivalent(NetworkProfileConfig? left, NetworkProfileConfig? right)
    {
        if (ReferenceEquals(left, right))
        {
            return true;
        }

        if (left is null || right is null)
        {
            return false;
        }

        if (left.Mode != right.Mode
            || !string.Equals(left.ExternalAdapterName, right.ExternalAdapterName, StringComparison.OrdinalIgnoreCase)
            || !string.Equals(left.VpnAdapterId, right.VpnAdapterId, StringComparison.OrdinalIgnoreCase)
            || !string.Equals(left.VpnAdapterName, right.VpnAdapterName, StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        int leftRules = left.WhitelistRules?.Count ?? 0;
        int rightRules = right.WhitelistRules?.Count ?? 0;
        if (leftRules != rightRules)
        {
            return false;
        }

        for (int i = 0; i < leftRules; i++)
        {
            if (left.WhitelistRules![i] != right.WhitelistRules![i])
            {
                return false;
            }
        }

        int leftPorts = left.PortMappings?.Count ?? 0;
        int rightPorts = right.PortMappings?.Count ?? 0;
        if (leftPorts != rightPorts)
        {
            return false;
        }

        for (int i = 0; i < leftPorts; i++)
        {
            if (left.PortMappings![i] != right.PortMappings![i])
            {
                return false;
            }
        }

        return true;
    }

    private static Dictionary<string, UserSettingsOverride>? ClearDeletedTemplateFromUserSettings(
        Dictionary<string, UserSettingsOverride>? userSettings,
        string deletedTemplateId)
    {
        if (userSettings is null || userSettings.Count == 0)
        {
            return userSettings;
        }

        Dictionary<string, UserSettingsOverride>? updated = null;
        foreach (KeyValuePair<string, UserSettingsOverride> pair in userSettings)
        {
            if (!string.Equals(pair.Value.DefaultTemplateId, deletedTemplateId, StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            updated ??= new Dictionary<string, UserSettingsOverride>(userSettings, StringComparer.OrdinalIgnoreCase);
            UserSettingsOverride cleared = pair.Value with { DefaultTemplateId = null };
            if (cleared.IsEmpty())
            {
                updated.Remove(pair.Key);
            }
            else
            {
                updated[pair.Key] = cleared;
            }
        }

        if (updated is null)
        {
            return userSettings;
        }

        return updated.Count == 0 ? null : updated;
    }

    private static Dictionary<string, UserSettingsOverride>? ClearDeletedSandboxFromUserSettings(
        Dictionary<string, UserSettingsOverride>? userSettings,
        string deletedSandboxId)
    {
        if (userSettings is null || userSettings.Count == 0)
        {
            return userSettings;
        }

        Dictionary<string, UserSettingsOverride>? updated = null;
        foreach (KeyValuePair<string, UserSettingsOverride> pair in userSettings)
        {
            if (!string.Equals(pair.Value.HomeSelectedSandboxId, deletedSandboxId, StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            updated ??= new Dictionary<string, UserSettingsOverride>(userSettings, StringComparer.OrdinalIgnoreCase);
            UserSettingsOverride cleared = pair.Value with { HomeSelectedSandboxId = null };
            if (cleared.IsEmpty())
            {
                updated.Remove(pair.Key);
            }
            else
            {
                updated[pair.Key] = cleared;
            }
        }

        if (updated is null)
        {
            return userSettings;
        }

        return updated.Count == 0 ? null : updated;
    }

    private static IReadOnlyList<BaseImageRecord> NormalizeBaseImages(IReadOnlyList<BaseImageRecord>? baseImages)
    {
        if (baseImages is null)
        {
            return [];
        }

        bool changed = false;
        for (int i = 0; i < baseImages.Count; i++)
        {
            BaseImageRecord? image = baseImages[i];
            if (image is null || image.GuestEnvironmentVersion <= 0)
            {
                changed = true;
                break;
            }
        }

        if (!changed)
        {
            return baseImages;
        }

        List<BaseImageRecord> cleaned = new(baseImages.Count);
        for (int i = 0; i < baseImages.Count; i++)
        {
            BaseImageRecord? image = baseImages[i];
            if (image is null)
            {
                continue;
            }

            cleaned.Add(image.GuestEnvironmentVersion <= 0
                ? image with { GuestEnvironmentVersion = GuestEnvironmentCompatibility.LegacyBaseImageFormatVersion }
                : image);
        }

        return cleaned;
    }

    private static IReadOnlyList<SoftwareTemplateRecord> NormalizeTemplates(IReadOnlyList<SoftwareTemplateRecord>? templates)
    {
        if (templates is null)
        {
            return [];
        }

        bool changed = false;
        for (int i = 0; i < templates.Count; i++)
        {
            SoftwareTemplateRecord? template = templates[i];
            if (template is null
                || template.InstalledSoftware is null
                || template.TemplateEnvironmentVersion <= 0)
            {
                changed = true;
                break;
            }
        }

        if (!changed)
        {
            return templates;
        }

        List<SoftwareTemplateRecord> cleaned = new(templates.Count);
        for (int i = 0; i < templates.Count; i++)
        {
            SoftwareTemplateRecord? template = templates[i];
            if (template is null)
            {
                continue;
            }

            if (template.InstalledSoftware is null || template.TemplateEnvironmentVersion <= 0)
            {
                cleaned.Add(template with
                {
                    InstalledSoftware = template.InstalledSoftware ?? [],
                    TemplateEnvironmentVersion = template.TemplateEnvironmentVersion <= 0
                        ? GuestEnvironmentCompatibility.LegacyTemplateEnvironmentVersion
                        : template.TemplateEnvironmentVersion,
                });
            }
            else
            {
                cleaned.Add(template);
            }
        }

        return cleaned;
    }

    private static IReadOnlyList<SandboxProfile> NormalizeSandboxes(
        IReadOnlyList<SandboxProfile>? sandboxes,
        SandvisorGlobalSettings settings)
    {
        if (sandboxes is null)
        {
            return [];
        }

        bool changed = false;
        for (int i = 0; i < sandboxes.Count; i++)
        {
            SandboxProfile? profile = sandboxes[i];
            if (profile is null
                || profile.Resources is null
                || profile.Resources.MemoryLimitMb < 512
                || profile.Resources.MemoryLimitMb > 65536
                || profile.Resources.ProcessorCount < 1
                || profile.Resources.ProcessorCount > 256
                || profile.Gpu is null
                || NeedsGpuNormalization(profile.Gpu)
                || profile.Network is null
                || !ReferenceEquals(WfpIsolationManager.SanitizeNetworkProfileForLoad(profile.Network), profile.Network)
                || profile.Redirection is null
                || profile.SharedFolders is null
                || profile.Snapshots is null
                || string.IsNullOrWhiteSpace(profile.BorderAccentHex)
                || ContainsNullElement(profile.SharedFolders)
                || NeedsSharedFolderNormalization(profile.SharedFolders)
                || ContainsNullElement(profile.Snapshots)
                || (profile.OwnerSid is not null
                    && (string.IsNullOrWhiteSpace(profile.OwnerSid)
                        || !string.Equals(profile.OwnerSid, profile.OwnerSid.Trim(), StringComparison.Ordinal))))
            {
                changed = true;
                break;
            }
        }

        if (!changed)
        {
            return sandboxes;
        }

        List<SandboxProfile> cleaned = new(sandboxes.Count);
        for (int i = 0; i < sandboxes.Count; i++)
        {
            SandboxProfile? profile = sandboxes[i];
            if (profile is null)
            {
                continue;
            }

            IReadOnlyList<SharedFolderRule> normalizedShares = NormalizeSharedFolders(profile.SharedFolders);
            IReadOnlyList<SnapshotRecord> normalizedSnapshots = RemoveNullElements(profile.Snapshots);
            string? normalizedOwnerSid = string.IsNullOrWhiteSpace(profile.OwnerSid)
                ? null
                : profile.OwnerSid.Trim();

            ResourceQuotaSettings rawResources = profile.Resources ?? new ResourceQuotaSettings();
            ResourceQuotaSettings normalizedResources = rawResources with
            {
                MemoryLimitMb = Math.Clamp(rawResources.MemoryLimitMb, 512, 65536),
                ProcessorCount = Math.Clamp(rawResources.ProcessorCount, 1, 256),
            };

            cleaned.Add(profile with
            {
                Resources = normalizedResources,
                Gpu = NormalizeGpuSettings(profile.Gpu),
                Network = WfpIsolationManager.SanitizeNetworkProfileForLoad(profile.Network),
                Redirection = profile.Redirection ?? new DeviceRedirectionSettings(),
                SharedFolders = normalizedShares,
                Snapshots = normalizedSnapshots,
                BorderAccentHex = string.IsNullOrWhiteSpace(profile.BorderAccentHex)
                    ? settings.DefaultBorderAccentHex
                    : profile.BorderAccentHex,
                OwnerSid = normalizedOwnerSid,
            });
        }

        return cleaned;
    }

    private static bool NeedsGpuNormalization(GpuSettings gpu)
    {
        if (gpu.Mode == GpuMode.MirrorAll)
        {
            return true;
        }

        if (gpu.Mode != GpuMode.SpecificDevice && !string.IsNullOrEmpty(gpu.DeviceInterfacePath))
        {
            return true;
        }

        if (gpu.Mode == GpuMode.SpecificDevice
            && gpu.DeviceInterfacePath is not null
            && (string.IsNullOrWhiteSpace(gpu.DeviceInterfacePath)
                || !string.Equals(gpu.DeviceInterfacePath, gpu.DeviceInterfacePath.Trim(), StringComparison.Ordinal)))
        {
            return true;
        }

        return false;
    }

    private static GpuSettings NormalizeGpuSettings(GpuSettings? gpu)
    {
        if (gpu is null)
        {
            return new GpuSettings(GpuMode.Disabled);
        }

        GpuMode mode = gpu.Mode == GpuMode.MirrorAll ? GpuMode.Default : gpu.Mode;
        string? interfacePath = mode == GpuMode.SpecificDevice && !string.IsNullOrWhiteSpace(gpu.DeviceInterfacePath)
            ? gpu.DeviceInterfacePath.Trim()
            : null;
        return new GpuSettings(mode, interfacePath);
    }

    private static bool NeedsSharedFolderNormalization(IReadOnlyList<SharedFolderRule> shares)
    {
        for (int i = 0; i < shares.Count; i++)
        {
            SharedFolderRule? rule = shares[i];
            if (rule is not null && rule.IsFile && !rule.UseSingleCopy && !rule.ReadOnly)
            {
                return true;
            }
        }

        return false;
    }

    private static IReadOnlyList<SharedFolderRule> NormalizeSharedFolders(IReadOnlyList<SharedFolderRule>? shares)
    {
        IReadOnlyList<SharedFolderRule> nonNull = RemoveNullElements(shares);
        if (!NeedsSharedFolderNormalization(nonNull))
        {
            return nonNull;
        }

        List<SharedFolderRule> normalized = new(nonNull.Count);
        for (int i = 0; i < nonNull.Count; i++)
        {
            SharedFolderRule rule = nonNull[i];
            normalized.Add(rule.IsFile && !rule.UseSingleCopy && !rule.ReadOnly
                ? rule with { ReadOnly = true }
                : rule);
        }

        return normalized;
    }

    private static bool ContainsNullElement<T>(IReadOnlyList<T> items)
        where T : class
    {
        for (int i = 0; i < items.Count; i++)
        {
            if (items[i] is null)
            {
                return true;
            }
        }

        return false;
    }

    private static IReadOnlyList<T> RemoveNullElements<T>(IReadOnlyList<T>? items)
        where T : class
    {
        if (items is null)
        {
            return [];
        }

        if (!ContainsNullElement(items))
        {
            return items;
        }

        List<T> cleaned = new(items.Count);
        for (int i = 0; i < items.Count; i++)
        {
            if (items[i] is not null)
            {
                cleaned.Add(items[i]);
            }
        }

        return cleaned;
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

    public static string NormalizeUiTheme(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw))
        {
            return "system";
        }

        string trimmed = raw.Trim();
        if (string.Equals(trimmed, "light", StringComparison.OrdinalIgnoreCase))
        {
            return "light";
        }

        if (string.Equals(trimmed, "dark", StringComparison.OrdinalIgnoreCase))
        {
            return "dark";
        }

        return "system";
    }

    public static bool TryNormalizeUiTheme(string? raw, out string normalized)
    {
        if (string.IsNullOrWhiteSpace(raw))
        {
            normalized = "system";
            return false;
        }

        string trimmed = raw.Trim();
        if (string.Equals(trimmed, "system", StringComparison.OrdinalIgnoreCase))
        {
            normalized = "system";
            return true;
        }

        if (string.Equals(trimmed, "light", StringComparison.OrdinalIgnoreCase))
        {
            normalized = "light";
            return true;
        }

        if (string.Equals(trimmed, "dark", StringComparison.OrdinalIgnoreCase))
        {
            normalized = "dark";
            return true;
        }

        normalized = "system";
        return false;
    }

    public static string NormalizeUiLanguage(string? raw)
    {
        return TryNormalizeUiLanguage(raw, out string normalized) ? normalized : "auto";
    }

    public static bool TryNormalizeUiLanguage(string? raw, out string normalized)
    {
        if (string.IsNullOrWhiteSpace(raw))
        {
            normalized = "auto";
            return false;
        }

        string trimmed = raw.Trim();
        if (string.Equals(trimmed, "auto", StringComparison.OrdinalIgnoreCase))
        {
            normalized = "auto";
            return true;
        }

        if (string.Equals(trimmed, "en-US", StringComparison.OrdinalIgnoreCase)
            || string.Equals(trimmed, "en", StringComparison.OrdinalIgnoreCase))
        {
            normalized = "en-US";
            return true;
        }

        if (string.Equals(trimmed, "zh-CN", StringComparison.OrdinalIgnoreCase)
            || string.Equals(trimmed, "zh-Hans", StringComparison.OrdinalIgnoreCase))
        {
            normalized = "zh-CN";
            return true;
        }

        if (string.Equals(trimmed, "zh-TW", StringComparison.OrdinalIgnoreCase)
            || string.Equals(trimmed, "zh-Hant", StringComparison.OrdinalIgnoreCase))
        {
            normalized = "zh-TW";
            return true;
        }

        if (string.Equals(trimmed, "ja-JP", StringComparison.OrdinalIgnoreCase)
            || string.Equals(trimmed, "ja", StringComparison.OrdinalIgnoreCase))
        {
            normalized = "ja-JP";
            return true;
        }

        normalized = "auto";
        return false;
    }

    public static string NormalizeToastPosition(string? value) =>
        TryNormalizeToastPosition(value, out string normalized) ? normalized : "bottom-right";

    public static bool TryNormalizeToastPosition(string? value, out string normalized)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            normalized = "bottom-right";
            return true;
        }

        string trimmed = value.Trim();
        if (string.Equals(trimmed, "bottom-right", StringComparison.OrdinalIgnoreCase))
        {
            normalized = "bottom-right";
            return true;
        }

        if (string.Equals(trimmed, "top-right", StringComparison.OrdinalIgnoreCase))
        {
            normalized = "top-right";
            return true;
        }

        if (string.Equals(trimmed, "bottom-left", StringComparison.OrdinalIgnoreCase))
        {
            normalized = "bottom-left";
            return true;
        }

        if (string.Equals(trimmed, "top-left", StringComparison.OrdinalIgnoreCase))
        {
            normalized = "top-left";
            return true;
        }

        normalized = "bottom-right";
        return false;
    }

    public static string NormalizeDropLocation(string? value) =>
        TryNormalizeDropLocation(value, out string normalized) ? normalized : "desktop";

    public static bool TryNormalizeDropLocation(string? value, out string normalized)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            normalized = "desktop";
            return true;
        }

        string trimmed = value.Trim();
        if (string.Equals(trimmed, "desktop", StringComparison.OrdinalIgnoreCase))
        {
            normalized = "desktop";
            return true;
        }

        if (string.Equals(trimmed, "downloads", StringComparison.OrdinalIgnoreCase))
        {
            normalized = "downloads";
            return true;
        }

        normalized = "desktop";
        return false;
    }

    public static string NormalizeLogLevel(string? value) =>
        TryNormalizeLogLevel(value, out string normalized) ? normalized : "standard";

    public static bool TryNormalizeLogLevel(string? value, out string normalized)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            normalized = "standard";
            return true;
        }

        string trimmed = value.Trim();
        if (string.Equals(trimmed, "standard", StringComparison.OrdinalIgnoreCase))
        {
            normalized = "standard";
            return true;
        }

        if (string.Equals(trimmed, "debug", StringComparison.OrdinalIgnoreCase))
        {
            normalized = "debug";
            return true;
        }

        normalized = "standard";
        return false;
    }

    public static string NormalizeHomeTargetMode(string? value) =>
        TryNormalizeHomeTargetMode(value, out string normalized) ? normalized : "new";

    public static bool TryNormalizeHomeTargetMode(string? value, out string normalized)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            normalized = "new";
            return true;
        }

        string trimmed = value.Trim();
        if (string.Equals(trimmed, "new", StringComparison.OrdinalIgnoreCase))
        {
            normalized = "new";
            return true;
        }

        if (string.Equals(trimmed, "existing", StringComparison.OrdinalIgnoreCase))
        {
            normalized = "existing";
            return true;
        }

        normalized = "new";
        return false;
    }

    public static string NormalizeBorderAccentHex(string? value) =>
        TryNormalizeBorderAccentHex(value, out string normalized) ? normalized : "#0066CC";

    public static bool TryNormalizeBorderAccentHex(string? value, out string normalized)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            normalized = "#0066CC";
            return true;
        }

        string trimmed = value.Trim();
        if ((trimmed.Length == 7 || trimmed.Length == 9) && trimmed[0] == '#')
        {
            bool allHex = true;
            for (int i = 1; i < trimmed.Length; i++)
            {
                if (!char.IsAsciiHexDigit(trimmed[i]))
                {
                    allHex = false;
                    break;
                }
            }

            if (allHex)
            {
                normalized = trimmed.ToUpperInvariant();
                return true;
            }
        }

        normalized = "#0066CC";
        return false;
    }

    public static string? TryNormalizeUserSid(string? rawSid)
    {
        if (string.IsNullOrWhiteSpace(rawSid))
        {
            return null;
        }

        string trimmed = rawSid.Trim();
        if (trimmed.Length > 128)
        {
            return null;
        }

        try
        {
            var sid = new SecurityIdentifier(trimmed);
            return sid.Value;
        }
        catch (ArgumentException)
        {
            return null;
        }
    }

    public static bool TryValidateSettings(
        SandvisorGlobalSettings settings,
        out SandvisorGlobalSettings sanitized,
        out string? errorMessage)
    {
        ArgumentNullException.ThrowIfNull(settings);
        sanitized = settings;
        errorMessage = null;

        if (!TryNormalizeUiTheme(settings.UiTheme, out string uiTheme))
        {
            errorMessage = $"Unsupported UI theme '{settings.UiTheme}'.";
            return false;
        }

        if (!TryNormalizeUiLanguage(settings.UiLanguage, out string uiLanguage))
        {
            errorMessage = $"Unsupported UI language '{settings.UiLanguage}'.";
            return false;
        }

        if (!TryNormalizeToastPosition(settings.ToastPosition, out string toastPosition))
        {
            errorMessage = $"Unsupported toast position '{settings.ToastPosition}'.";
            return false;
        }

        if (!TryNormalizeDropLocation(settings.DefaultDropLocation, out string dropLocation))
        {
            errorMessage = $"Unsupported drop location '{settings.DefaultDropLocation}'.";
            return false;
        }

        if (!TryNormalizeBorderAccentHex(settings.DefaultBorderAccentHex, out string borderAccentHex))
        {
            errorMessage = $"Invalid border accent color '{settings.DefaultBorderAccentHex}'. Expected #RRGGBB or #AARRGGBB.";
            return false;
        }

        if (!TryNormalizeLogLevel(settings.LogLevel, out string logLevel))
        {
            errorMessage = $"Unsupported log level '{settings.LogLevel}'.";
            return false;
        }

        if (!TryNormalizeHomeTargetMode(settings.HomeTargetMode, out string homeTargetMode))
        {
            errorMessage = $"Unsupported home target mode '{settings.HomeTargetMode}'.";
            return false;
        }

        if (settings.ProcessExitGracePeriodSeconds < 0 || settings.ProcessExitGracePeriodSeconds > 3600)
        {
            errorMessage = "Process exit grace period must be between 0 and 3600 seconds.";
            return false;
        }

        if (settings.DefaultProcessorCount < 1 || settings.DefaultProcessorCount > 256)
        {
            errorMessage = "Default processor count must be between 1 and 256.";
            return false;
        }

        if (settings.DefaultMemoryLimitMb < 1024 || settings.DefaultMemoryLimitMb > 65536)
        {
            errorMessage = "Default memory limit must be between 1024 MB and 65536 MB.";
            return false;
        }

        if (settings.TemplateProcessorCount < 1 || settings.TemplateProcessorCount > 256)
        {
            errorMessage = "Template processor count must be between 1 and 256.";
            return false;
        }

        if (settings.TemplateMemoryLimitMb < 1024 || settings.TemplateMemoryLimitMb > 65536)
        {
            errorMessage = "Template memory limit must be between 1024 MB and 65536 MB.";
            return false;
        }

        if (settings.MaxTelemetryStorageMb < 64 || settings.MaxTelemetryStorageMb > 16384)
        {
            errorMessage = "Max telemetry storage must be between 64 MB and 16384 MB.";
            return false;
        }

        if (settings.MaxActivityStorageMb < 64 || settings.MaxActivityStorageMb > 16384)
        {
            errorMessage = "Max activity history storage must be between 64 MB and 16384 MB.";
            return false;
        }

        if (settings.DefaultCustomNetworkProfile is not null
            && !WfpIsolationManager.TryValidateNetworkProfile(settings.DefaultCustomNetworkProfile, out string? defaultNetErr))
        {
            errorMessage = defaultNetErr ?? "Invalid default custom network profile.";
            return false;
        }

        if (settings.TemplateCustomNetworkProfile is not null
            && !WfpIsolationManager.TryValidateNetworkProfile(settings.TemplateCustomNetworkProfile, out string? templateNetErr))
        {
            errorMessage = templateNetErr ?? "Invalid template custom network profile.";
            return false;
        }

        if (!string.IsNullOrWhiteSpace(settings.DefaultTemplateId)
            && !ResourceIdValidator.IsValidId(settings.DefaultTemplateId.Trim()))
        {
            errorMessage = $"Invalid default template ID '{settings.DefaultTemplateId}'.";
            return false;
        }

        if (!string.IsNullOrWhiteSpace(settings.HomeSelectedSandboxId)
            && !ResourceIdValidator.IsValidId(settings.HomeSelectedSandboxId.Trim()))
        {
            errorMessage = $"Invalid selected sandbox ID '{settings.HomeSelectedSandboxId}'.";
            return false;
        }

        sanitized = settings with
        {
            UiTheme = uiTheme,
            UiLanguage = uiLanguage,
            ToastPosition = toastPosition,
            DefaultDropLocation = dropLocation,
            DefaultBorderAccentHex = borderAccentHex,
            LogLevel = logLevel,
            HomeTargetMode = homeTargetMode,
            DefaultTemplateId = string.IsNullOrWhiteSpace(settings.DefaultTemplateId)
                ? null
                : settings.DefaultTemplateId.Trim(),
            HomeSelectedSandboxId = string.IsNullOrWhiteSpace(settings.HomeSelectedSandboxId)
                ? null
                : settings.HomeSelectedSandboxId.Trim(),
            DefaultGpuMode = settings.DefaultGpuMode == GpuMode.MirrorAll
                ? GpuMode.Default
                : settings.DefaultGpuMode,
            HomeFileDeliveryMode = settings.HomeFileDeliveryMode == FileDeliveryMode.MapReadWrite
                ? FileDeliveryMode.Auto
                : settings.HomeFileDeliveryMode,
            EnableApiHooking = settings.EnableBehaviorMonitoring && settings.EnableApiHooking,
        };
        return true;
    }

    private async Task SaveUnlockedAsync(
        SandvisorStateDocument document,
        CancellationToken cancellationToken)
    {
        if (!Directory.Exists(DataRootPath))
        {
            EnsureDirectoryStructure();
        }
        else if (PipeSecurityHelper.IsCurrentProcessElevatedAdmin())
        {
            // Verify root ownership and non-reparse status on writes without recursively
            // walking every VHDX and telemetry artifact on each state.json save.
            DirectoryAclHelper.VerifyAdminOnlyDirectoryRoot(DataRootPath);
        }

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

    private SandvisorStateDocument CreateDefaultStateDocument()
    {
        return new SandvisorStateDocument(
            SchemaVersion: CurrentSchemaVersion,
            Settings: new SandvisorGlobalSettings(DataRootPath: DataRootPath),
            BaseImages: [],
            Templates: [],
            Sandboxes: []);
    }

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
