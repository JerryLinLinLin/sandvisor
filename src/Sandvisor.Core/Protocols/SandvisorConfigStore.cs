using System.Globalization;
using System.Text.Json;
using Sandvisor.Core.Interop;
using Sandvisor.Core.Models;

namespace Sandvisor.Core.Protocols;

public sealed class SandvisorConfigStore : IDisposable
{
    public const int CurrentSchemaVersion = 4;
    public const string StateFileName = "state.json";
    public const string BaseImagesDirectoryName = "base-images";
    public const string TemplatesDirectoryName = "templates";
    public const string SandboxesDirectoryName = "sandboxes";
    public const string SnapshotsDirectoryName = "snapshots";
    public const string EphemeralDirectoryName = "ephemeral";
    public const string CacheDirectoryName = "cache";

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
    }

    public string DataRootPath { get; }

    public string StateFilePath { get; }

    public string BaseImagesDirectory { get; }

    public string TemplatesDirectory { get; }

    public string SandboxesDirectory { get; }

    public string SnapshotsDirectory { get; }

    public string EphemeralDirectory { get; }

    public string CacheDirectory { get; }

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

    public async Task<SandvisorGlobalSettings> UpdateSettingsAsync(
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
            SandvisorGlobalSettings normalized = settings with
            {
                DataRootPath = Path.GetFullPath(settings.DataRootPath),
                HomeFileDeliveryMode = settings.HomeFileDeliveryMode == FileDeliveryMode.MapReadWrite
                    ? FileDeliveryMode.Auto
                    : settings.HomeFileDeliveryMode,
            };

            bool dataRootChanged = !string.Equals(
                Path.TrimEndingDirectorySeparator(Path.GetFullPath(state.Settings.DataRootPath)),
                Path.TrimEndingDirectorySeparator(normalized.DataRootPath),
                StringComparison.OrdinalIgnoreCase);

            EnsureDirectoryStructure(
                normalized.DataRootPath,
                takeOwnershipIfExistingRealDirectory: dataRootChanged);

            SandvisorStateDocument updated = state with { Settings = normalized };
            await SaveUnlockedAsync(updated, cancellationToken).ConfigureAwait(false);
            return normalized;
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

            SandvisorStateDocument updated = state with
            {
                Settings = settings,
                Templates = templates,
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
            SandvisorStateDocument updated = state with { Sandboxes = sandboxes };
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
            TryBackupCorruptStateFileBestEffort();
            SandvisorStateDocument recovered = CreateDefaultStateDocument();
            await SaveUnlockedAsync(recovered, cancellationToken).ConfigureAwait(false);
            return recovered;
        }

        if (loaded is null)
        {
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

        return current with { SchemaVersion = CurrentSchemaVersion };
    }

    private SandvisorStateDocument NormalizeLoadedState(SandvisorStateDocument loaded)
    {
        SandvisorGlobalSettings normalizedSettings = NormalizeSettings(loaded.Settings);
        IReadOnlyList<BaseImageRecord> normalizedBaseImages = NormalizeBaseImages(loaded.BaseImages);
        IReadOnlyList<SoftwareTemplateRecord> normalizedTemplates = NormalizeTemplates(loaded.Templates);
        IReadOnlyList<SandboxProfile> normalizedSandboxes = NormalizeSandboxes(loaded.Sandboxes, normalizedSettings);

        if (ReferenceEquals(normalizedSettings, loaded.Settings)
            && ReferenceEquals(normalizedBaseImages, loaded.BaseImages)
            && ReferenceEquals(normalizedTemplates, loaded.Templates)
            && ReferenceEquals(normalizedSandboxes, loaded.Sandboxes))
        {
            return loaded;
        }

        return loaded with
        {
            Settings = normalizedSettings,
            BaseImages = normalizedBaseImages,
            Templates = normalizedTemplates,
            Sandboxes = normalizedSandboxes,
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
        string resolvedAccent = string.IsNullOrWhiteSpace(settings.DefaultBorderAccentHex)
            ? "#0066CC"
            : settings.DefaultBorderAccentHex;
        string resolvedUiLanguage = string.IsNullOrWhiteSpace(settings.UiLanguage)
            ? "auto"
            : settings.UiLanguage;
        string resolvedUiTheme = string.IsNullOrWhiteSpace(settings.UiTheme)
            ? "system"
            : settings.UiTheme;
        string resolvedDropLocation = string.IsNullOrWhiteSpace(settings.DefaultDropLocation)
            ? "desktop"
            : settings.DefaultDropLocation;
        string resolvedToastPosition = string.IsNullOrWhiteSpace(settings.ToastPosition)
            ? "bottom-right"
            : settings.ToastPosition;
        string resolvedLogLevel = string.IsNullOrWhiteSpace(settings.LogLevel)
            ? "standard"
            : settings.LogLevel;
        int resolvedGraceSeconds = settings.ProcessExitGracePeriodSeconds < 0
            ? 0
            : settings.ProcessExitGracePeriodSeconds;
        int resolvedDefaultCpu = settings.DefaultProcessorCount <= 0
            ? 4
            : settings.DefaultProcessorCount;
        int resolvedDefaultMemoryMb = settings.DefaultMemoryLimitMb <= 0
            ? 4096
            : settings.DefaultMemoryLimitMb;
        int resolvedTemplateCpu = settings.TemplateProcessorCount <= 0
            ? 4
            : settings.TemplateProcessorCount;
        int resolvedTemplateMemoryMb = settings.TemplateMemoryLimitMb <= 0
            ? 4096
            : settings.TemplateMemoryLimitMb;
        int resolvedMaxTelemetryMb = settings.MaxTelemetryStorageMb <= 0
            ? 1024
            : settings.MaxTelemetryStorageMb;
        GpuMode resolvedDefaultGpuMode = settings.DefaultGpuMode == GpuMode.MirrorAll
            ? GpuMode.Default
            : settings.DefaultGpuMode;
        string resolvedHomeTargetMode = string.Equals(settings.HomeTargetMode, "existing", StringComparison.OrdinalIgnoreCase)
            ? "existing"
            : "new";
        string? resolvedHomeSelectedSandboxId = string.IsNullOrWhiteSpace(settings.HomeSelectedSandboxId)
            ? null
            : settings.HomeSelectedSandboxId.Trim();
        FileDeliveryMode resolvedHomeFileDeliveryMode = settings.HomeFileDeliveryMode == FileDeliveryMode.MapReadWrite
            ? FileDeliveryMode.Auto
            : settings.HomeFileDeliveryMode;

        if (ReferenceEquals(resolvedDataRoot, settings.DataRootPath)
            && ReferenceEquals(resolvedAccent, settings.DefaultBorderAccentHex)
            && ReferenceEquals(resolvedUiLanguage, settings.UiLanguage)
            && ReferenceEquals(resolvedUiTheme, settings.UiTheme)
            && ReferenceEquals(resolvedDropLocation, settings.DefaultDropLocation)
            && ReferenceEquals(resolvedToastPosition, settings.ToastPosition)
            && ReferenceEquals(resolvedLogLevel, settings.LogLevel)
            && resolvedGraceSeconds == settings.ProcessExitGracePeriodSeconds
            && resolvedDefaultCpu == settings.DefaultProcessorCount
            && resolvedDefaultMemoryMb == settings.DefaultMemoryLimitMb
            && resolvedDefaultGpuMode == settings.DefaultGpuMode
            && resolvedTemplateCpu == settings.TemplateProcessorCount
            && resolvedTemplateMemoryMb == settings.TemplateMemoryLimitMb
            && resolvedMaxTelemetryMb == settings.MaxTelemetryStorageMb
            && string.Equals(resolvedHomeTargetMode, settings.HomeTargetMode, StringComparison.Ordinal)
            && string.Equals(resolvedHomeSelectedSandboxId, settings.HomeSelectedSandboxId, StringComparison.Ordinal)
            && resolvedHomeFileDeliveryMode == settings.HomeFileDeliveryMode)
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
            HomeTargetMode = resolvedHomeTargetMode,
            HomeSelectedSandboxId = resolvedHomeSelectedSandboxId,
            HomeFileDeliveryMode = resolvedHomeFileDeliveryMode,
        };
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
                || profile.Gpu is null
                || NeedsGpuNormalization(profile.Gpu)
                || profile.Network is null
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

            cleaned.Add(profile with
            {
                Resources = profile.Resources ?? new ResourceQuotaSettings(),
                Gpu = NormalizeGpuSettings(profile.Gpu),
                Network = profile.Network ?? new NetworkProfileConfig(NetworkIsolationMode.AirGapped),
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

    private async Task SaveUnlockedAsync(
        SandvisorStateDocument document,
        CancellationToken cancellationToken)
    {
        EnsureDirectoryStructure();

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
