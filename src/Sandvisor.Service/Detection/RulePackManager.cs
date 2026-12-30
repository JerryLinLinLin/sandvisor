using System.Globalization;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Win32.SafeHandles;
using Sandvisor.Core.Detection;
using Sandvisor.Core.Interop;
using Sandvisor.Core.Localization;
using Sandvisor.Core.Models;
using Sandvisor.Core.Protocols;
using Sandvisor.Matcher.OpenRules;
using CoreAstaRuleLayer = Sandvisor.Core.Detection.AstaRuleLayer;
using MatcherAstaRuleLayer = Sandvisor.Matcher.OpenRules.AstaRuleLayer;

namespace Sandvisor.Service.Detection;

internal sealed record CustomRulePackManifestEntry(
    string PackId,
    string Name,
    string FileName,
    DateTimeOffset ImportedUtc,
    bool Enabled = true);

internal sealed record PersistedRulePackConfig(
    int SchemaVersion,
    Dictionary<string, bool> BuiltInEnabledOverrides,
    List<CustomRulePackManifestEntry> CustomPacks);

[JsonSourceGenerationOptions(
    PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase,
    DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
    WriteIndented = true)]
[JsonSerializable(typeof(PersistedRulePackConfig))]
[JsonSerializable(typeof(CustomRulePackManifestEntry))]
[JsonSerializable(typeof(List<CustomRulePackManifestEntry>))]
[JsonSerializable(typeof(Dictionary<string, bool>))]
internal sealed partial class RulePackConfigJsonContext : JsonSerializerContext;

/// <summary>
/// Manages embedded built-in <c>Asta</c> rule packs, administrator enable/disable overrides in
/// <c>&lt;DataRoot&gt;\detection\rule-config.json</c>, and TOCTOU-hardened administrator-imported
/// custom JSON packs under <c>&lt;DataRoot&gt;\detection\custom\&lt;packId&gt;.json</c>.
/// Lazily creates <c>detection\</c> and <c>detection\custom\</c> strictly on first write so
/// clean installs and empty-directory uninstalls remain untouched.
/// </summary>
internal sealed partial class RulePackManager
{
    private const int CurrentConfigSchemaVersion = 2;
    private const string DetectionDirectoryName = "detection";
    private const string CustomSubdirectoryName = "custom";
    private const string RuleConfigFileName = "rule-config.json";
    private const int MaxConfigFileBytes = 256 * 1024;
    private const int MaxDisplayNameChars = 120;

    private sealed record LoadedCustomPack(
        CustomRulePackManifestEntry Metadata,
        OpenRuleSet RuleSet);

    private sealed record CompiledSelectionSnapshot(
        long Revision,
        IReadOnlyList<OpenRuleSet> ActiveRuleSets,
        IReadOnlyList<RulePackInfo> AllPackInfos);

    private readonly string _detectionDirectory;
    private readonly string _customDirectory;
    private readonly string _configPath;
    private readonly ILogger _logger;
    private readonly Lock _syncLock = new();

    private Dictionary<string, bool> _builtInOverrides = new(StringComparer.OrdinalIgnoreCase);
    private List<LoadedCustomPack> _customPacks = [];
    private CompiledSelectionSnapshot? _selection;
    private long _selectionRevision;
    private int _loadedFutureSchemaVersion;

    public RulePackManager(string dataRootPath, ILogger? logger = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(dataRootPath);

        string fullRoot = Path.GetFullPath(dataRootPath);
        _detectionDirectory = Path.Combine(fullRoot, DetectionDirectoryName);
        _customDirectory = Path.Combine(_detectionDirectory, CustomSubdirectoryName);
        _configPath = Path.Combine(_detectionDirectory, RuleConfigFileName);
        _logger = logger ?? NullLogger.Instance;
    }

    public string DetectionDirectory => _detectionDirectory;

    public string CustomDirectory => _customDirectory;

    public long SelectionRevision => EnsureLoaded().Revision;

    public IReadOnlyList<OpenRuleSet> GetActiveRuleSets() => EnsureLoaded().ActiveRuleSets;

    public ListRulePacksResponse ListRulePacks(string? languageCode = null)
    {
        CompiledSelectionSnapshot snapshot = EnsureLoaded();
        IReadOnlyList<RulePackInfo> localizedPacks = LocalizePackInfos(snapshot.AllPackInfos, languageCode);
        return new ListRulePacksResponse(
            Packs: localizedPacks,
            MaxCustomPacks: OpenRuleSet.MaxCustomSources,
            MaxTotalCustomGraphRules: OpenRuleSet.MaxCustomGraphs);
    }

    public IpcResponse HandleListRulePacks(string requestId, string? languageCode = null)
    {
        return new IpcResponse(
            RequestId: requestId,
            Success: true,
            RulePacks: ListRulePacks(languageCode));
    }

    public IpcResponse HandleGetRulePackPreview(
        string requestId,
        GetRulePackPreviewRequest? request)
    {
        if (request is null || string.IsNullOrWhiteSpace(request.PackId))
        {
            return new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: SandvisorLocalizer.Get("ServiceErr.MissingPayload"),
                ErrorCode: IpcErrorCodes.InvalidArgument);
        }

        string packId = request.PackId.Trim();

        try
        {
            if (BuiltInRulePackRegistry.TryGetDescriptor(packId, out RulePackDescriptor? builtIn)
                && builtIn is not null)
            {
                string rawJson = BuiltInRulePackRegistry.GetRawJson(builtIn.PackId);
                return new IpcResponse(
                    RequestId: requestId,
                    Success: true,
                    RulePackPreview: new RulePackPreviewResponse(builtIn.PackId, rawJson));
            }

            string? customPackId = null;
            byte[]? customUtf8 = null;
            lock (_syncLock)
            {
                EnsureLoadedLocked();
                int index = FindCustomPackIndexLocked(packId);
                if (index >= 0)
                {
                    LoadedCustomPack custom = _customPacks[index];
                    customPackId = custom.Metadata.PackId;
                    customUtf8 = custom.RuleSet.Export();
                }
            }

            if (customPackId is null || customUtf8 is null)
            {
                return new IpcResponse(
                    requestId,
                    Success: false,
                    ErrorMessage: $"Rule pack '{packId}' was not found.",
                    ErrorCode: IpcErrorCodes.NotFound);
            }

            return new IpcResponse(
                RequestId: requestId,
                Success: true,
                RulePackPreview: new RulePackPreviewResponse(customPackId, Encoding.UTF8.GetString(customUtf8)));
        }
        catch (Exception ex) when (ex is KeyNotFoundException or FileNotFoundException)
        {
            return new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: ex.Message,
                ErrorCode: IpcErrorCodes.NotFound);
        }
        catch (Exception ex) when (ex is InvalidDataException or ArgumentException or UnauthorizedAccessException or IOException)
        {
            return new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: ex.Message,
                ErrorCode: ex is UnauthorizedAccessException ? IpcErrorCodes.AccessDenied : IpcErrorCodes.InvalidArgument);
        }
    }

    public IpcResponse HandleToggleRulePack(
        string requestId,
        ToggleRulePackRequest? request)
    {
        if (request is null || string.IsNullOrWhiteSpace(request.PackId))
        {
            return new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: SandvisorLocalizer.Get("ServiceErr.MissingPayload"),
                ErrorCode: IpcErrorCodes.InvalidArgument);
        }

        string packId = request.PackId.Trim();

        try
        {
            RulePackInfo? updatedPack;
            CompiledSelectionSnapshot updatedSnapshot;

            lock (_syncLock)
            {
                EnsureLoadedLocked();

                bool isBuiltIn = BuiltInRulePackRegistry.TryGetDescriptor(packId, out RulePackDescriptor? builtInDescriptor)
                    && builtInDescriptor is not null;
                bool hadPreviousBuiltInOverride = false;
                bool previousBuiltInOverride = false;
                int customIndex = -1;
                LoadedCustomPack? previousCustomPack = null;

                if (isBuiltIn)
                {
                    hadPreviousBuiltInOverride = _builtInOverrides.TryGetValue(
                        builtInDescriptor!.PackId,
                        out previousBuiltInOverride);

                    if (request.Enabled == builtInDescriptor.DefaultEnabled)
                    {
                        _builtInOverrides.Remove(builtInDescriptor.PackId);
                    }
                    else
                    {
                        _builtInOverrides[builtInDescriptor.PackId] = request.Enabled;
                    }
                }
                else
                {
                    customIndex = FindCustomPackIndexLocked(packId);
                    if (customIndex < 0)
                    {
                        return new IpcResponse(
                            requestId,
                            Success: false,
                            ErrorMessage: $"Rule pack '{packId}' was not found.",
                            ErrorCode: IpcErrorCodes.NotFound);
                    }

                    previousCustomPack = _customPacks[customIndex];
                    _customPacks[customIndex] = previousCustomPack with
                    {
                        Metadata = previousCustomPack.Metadata with { Enabled = request.Enabled },
                    };
                }

                try
                {
                    CompiledSelectionSnapshot candidate = BuildAndValidateSelectionLocked();
                    PersistConfigLocked();
                    _selection = candidate;
                    updatedSnapshot = candidate;
                    updatedPack = FindPackInfo(candidate.AllPackInfos, packId);
                }
                catch
                {
                    if (isBuiltIn)
                    {
                        if (hadPreviousBuiltInOverride)
                        {
                            _builtInOverrides[builtInDescriptor!.PackId] = previousBuiltInOverride;
                        }
                        else
                        {
                            _builtInOverrides.Remove(builtInDescriptor!.PackId);
                        }
                    }
                    else if (customIndex >= 0 && previousCustomPack is not null)
                    {
                        _customPacks[customIndex] = previousCustomPack;
                    }

                    throw;
                }
            }

            return new IpcResponse(
                RequestId: requestId,
                Success: true,
                RulePack: updatedPack,
                RulePacks: new ListRulePacksResponse(
                    updatedSnapshot.AllPackInfos,
                    OpenRuleSet.MaxCustomSources,
                    OpenRuleSet.MaxCustomGraphs));
        }
        catch (Exception ex) when (ex is InvalidDataException or ArgumentException or UnauthorizedAccessException or IOException)
        {
            return new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: ex.Message,
                ErrorCode: ex is UnauthorizedAccessException ? IpcErrorCodes.AccessDenied : IpcErrorCodes.InvalidArgument);
        }
    }

    public IpcResponse HandleImportCustomRulePack(
        string requestId,
        ImportCustomRulePackRequest? request,
        CallerIdentityInfo caller)
    {
        ArgumentNullException.ThrowIfNull(caller);

        if (request is null || string.IsNullOrWhiteSpace(request.SourceFilePath))
        {
            return new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: SandvisorLocalizer.Get("ServiceErr.MissingPayload"),
                ErrorCode: IpcErrorCodes.InvalidArgument);
        }

        byte[] rawBytes;
        string defaultLeafName;
        try
        {
            (SafeFileHandle handle, string finalPath, long fileLength) =
                SafeHostFileAccess.OpenFileHandleExclusiveWriteLockedNoReparseAsCaller(
                    caller,
                    request.SourceFilePath);

            using (handle)
            {
                if (fileLength < 1)
                {
                    return new IpcResponse(
                        requestId,
                        Success: false,
                        ErrorMessage: "Custom rule pack file is empty.",
                        ErrorCode: IpcErrorCodes.InvalidArgument);
                }

                if (fileLength > OpenRuleSet.MaxBytes)
                {
                    return new IpcResponse(
                        requestId,
                        Success: false,
                        ErrorMessage: string.Create(
                            CultureInfo.InvariantCulture,
                            $"Custom rule pack exceeds maximum allowed size ({OpenRuleSet.MaxBytes} bytes)."),
                        ErrorCode: IpcErrorCodes.PayloadTooLarge);
                }

                defaultLeafName = Path.GetFileNameWithoutExtension(finalPath);
                rawBytes = ReadBoundedBytesFromLockedHandle(handle, (int)fileLength, OpenRuleSet.MaxBytes);
            }
        }
        catch (FileNotFoundException ex)
        {
            return new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: ex.Message,
                ErrorCode: IpcErrorCodes.NotFound);
        }
        catch (DirectoryNotFoundException ex)
        {
            return new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: ex.Message,
                ErrorCode: IpcErrorCodes.NotFound);
        }
        catch (UnauthorizedAccessException ex)
        {
            return new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: ex.Message,
                ErrorCode: IpcErrorCodes.AccessDenied);
        }
        catch (Exception ex) when (ex is ArgumentException or IOException or InvalidDataException)
        {
            return new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: ex.Message,
                ErrorCode: IpcErrorCodes.InvalidArgument);
        }

        string displayName = SanitizeDisplayName(
            !string.IsNullOrWhiteSpace(request.DisplayName) ? request.DisplayName : defaultLeafName);

        try
        {
            RulePackInfo importedInfo;
            CompiledSelectionSnapshot updatedSnapshot;

            lock (_syncLock)
            {
                EnsureLoadedLocked();

                if (_customPacks.Count >= OpenRuleSet.MaxCustomSources)
                {
                    return new IpcResponse(
                        requestId,
                        Success: false,
                        ErrorMessage: string.Create(
                            CultureInfo.InvariantCulture,
                            $"At most {OpenRuleSet.MaxCustomSources} custom rule packs may be imported."),
                        ErrorCode: IpcErrorCodes.PreconditionFailed);
                }

                string packId = GenerateUniqueCustomPackIdLocked();
                OpenRuleSet parsed = OpenRuleSet.Parse(rawBytes, MatcherAstaRuleLayer.Custom, packId);

                var existingCustomSets = new List<OpenRuleSet>(_customPacks.Count);
                for (int i = 0; i < _customPacks.Count; i++)
                {
                    existingCustomSets.Add(_customPacks[i].RuleSet);
                }

                OpenRuleSet.ValidateCustomPack(
                    parsed,
                    BuiltInRulePackRegistry.AllRuleSets,
                    existingCustomSets);

                byte[] canonicalUtf8 = OpenRuleJson.Encode(parsed);
                string fileName = packId + ".json";

                EnsureDetectionDirectoriesForWrite(includeCustomDirectory: true);

                string destPath = Path.Combine(_customDirectory, fileName);
                if (!ResourceIdValidator.IsPathWithinDirectory(destPath, _customDirectory))
                {
                    throw new UnauthorizedAccessException("Custom rule pack destination escapes the custom directory.");
                }

                _ = SafeHostFileAccess.WriteLocalFileAtomicallyNoReparse(
                    destPath,
                    canonicalUtf8,
                    overwrite: false,
                    canonicalDest =>
                    {
                        if (!ResourceIdValidator.IsPathWithinDirectory(canonicalDest, _customDirectory))
                        {
                            throw new UnauthorizedAccessException(
                                "Custom rule pack destination escaped the custom directory.");
                        }
                    });

                var entry = new CustomRulePackManifestEntry(
                    PackId: packId,
                    Name: displayName,
                    FileName: fileName,
                    ImportedUtc: DateTimeOffset.UtcNow,
                    Enabled: true);
                var loadedPack = new LoadedCustomPack(entry, parsed);

                _customPacks.Add(loadedPack);
                try
                {
                    CompiledSelectionSnapshot candidate = BuildAndValidateSelectionLocked();
                    PersistConfigLocked();
                    _selection = candidate;
                    updatedSnapshot = candidate;
                    importedInfo = FindPackInfo(candidate.AllPackInfos, packId)!;
                }
                catch
                {
                    _customPacks.Remove(loadedPack);
                    TryDeleteFileBestEffort(destPath);
                    throw;
                }
            }

            LogCustomRulePackImported(_logger, importedInfo.PackId, importedInfo.RuleCount, importedInfo.GraphRuleCount);
            return new IpcResponse(
                RequestId: requestId,
                Success: true,
                RulePack: importedInfo,
                RulePacks: new ListRulePacksResponse(
                    updatedSnapshot.AllPackInfos,
                    OpenRuleSet.MaxCustomSources,
                    OpenRuleSet.MaxCustomGraphs));
        }
        catch (InvalidDataException ex)
        {
            return new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: ex.Message,
                ErrorCode: IpcErrorCodes.InvalidArgument);
        }
        catch (UnauthorizedAccessException ex)
        {
            return new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: ex.Message,
                ErrorCode: IpcErrorCodes.AccessDenied);
        }
        catch (Exception ex) when (ex is ArgumentException or IOException)
        {
            return new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: ex.Message,
                ErrorCode: IpcErrorCodes.InvalidArgument);
        }
    }

    public IpcResponse HandleDeleteCustomRulePack(
        string requestId,
        DeleteCustomRulePackRequest? request)
    {
        if (request is null || string.IsNullOrWhiteSpace(request.PackId))
        {
            return new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: SandvisorLocalizer.Get("ServiceErr.MissingPayload"),
                ErrorCode: IpcErrorCodes.InvalidArgument);
        }

        string packId = request.PackId.Trim();
        if (BuiltInRulePackRegistry.TryGetDescriptor(packId, out _))
        {
            return new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: $"Built-in rule pack '{packId}' cannot be deleted.",
                ErrorCode: IpcErrorCodes.InvalidArgument);
        }

        try
        {
            CompiledSelectionSnapshot updatedSnapshot;
            lock (_syncLock)
            {
                EnsureLoadedLocked();

                int index = FindCustomPackIndexLocked(packId);
                if (index < 0)
                {
                    return new IpcResponse(
                        requestId,
                        Success: false,
                        ErrorMessage: $"Custom rule pack '{packId}' was not found.",
                        ErrorCode: IpcErrorCodes.NotFound);
                }

                LoadedCustomPack removed = _customPacks[index];
                string filePath = Path.Combine(_customDirectory, removed.Metadata.FileName);

                _customPacks.RemoveAt(index);
                try
                {
                    CompiledSelectionSnapshot candidate = BuildAndValidateSelectionLocked();
                    PersistConfigLocked();
                    _selection = candidate;
                    updatedSnapshot = candidate;
                }
                catch
                {
                    _customPacks.Insert(index, removed);
                    throw;
                }

                if (ResourceIdValidator.IsPathWithinDirectory(filePath, _customDirectory)
                    && File.Exists(filePath)
                    && (File.GetAttributes(filePath) & FileAttributes.ReparsePoint) == 0)
                {
                    TryDeleteFileBestEffort(filePath);
                }
            }

            LogCustomRulePackDeleted(_logger, packId);
            return new IpcResponse(
                RequestId: requestId,
                Success: true,
                RulePacks: new ListRulePacksResponse(
                    updatedSnapshot.AllPackInfos,
                    OpenRuleSet.MaxCustomSources,
                    OpenRuleSet.MaxCustomGraphs));
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or IOException or InvalidDataException)
        {
            return new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: ex.Message,
                ErrorCode: ex is UnauthorizedAccessException ? IpcErrorCodes.AccessDenied : IpcErrorCodes.InvalidArgument);
        }
    }

    private CompiledSelectionSnapshot EnsureLoaded()
    {
        CompiledSelectionSnapshot? existing = Volatile.Read(ref _selection);
        if (existing is not null)
        {
            return existing;
        }

        lock (_syncLock)
        {
            EnsureLoadedLocked();
            return _selection!;
        }
    }

    private void EnsureLoadedLocked()
    {
        if (_selection is not null)
        {
            return;
        }

        _builtInOverrides = new Dictionary<string, bool>(StringComparer.OrdinalIgnoreCase);
        _customPacks = [];

        // Strictly read-only load when no config exists: NEVER create <DataRoot>\detection\ or custom\ here!
        PersistedRulePackConfig? config = TryLoadPersistedConfigLocked();
        bool migratedLegacyConfig = false;
        int migratedFromSchemaVersion = 0;
        bool anyCustomPackLoadFailed = false;
        _loadedFutureSchemaVersion = 0;
        if (config is not null)
        {
            if (config.SchemaVersion > CurrentConfigSchemaVersion)
            {
                _loadedFutureSchemaVersion = config.SchemaVersion;
            }

            if (config.BuiltInEnabledOverrides is not null)
            {
                if (config.SchemaVersion < CurrentConfigSchemaVersion)
                {
                    migratedLegacyConfig = true;
                    migratedFromSchemaVersion = config.SchemaVersion;
                    ApplyMigratedBuiltInOverridesLocked(config.BuiltInEnabledOverrides);
                }
                else
                {
                    foreach (KeyValuePair<string, bool> pair in config.BuiltInEnabledOverrides)
                    {
                        if (BuiltInRulePackRegistry.TryGetDescriptor(pair.Key, out RulePackDescriptor? desc)
                            && desc is not null
                            && pair.Value != desc.DefaultEnabled)
                        {
                            _builtInOverrides[desc.PackId] = pair.Value;
                        }
                    }
                }
            }
            else if (config.SchemaVersion < CurrentConfigSchemaVersion)
            {
                migratedLegacyConfig = true;
                migratedFromSchemaVersion = config.SchemaVersion;
            }

            if (config.CustomPacks is { Count: > 0 })
            {
                if (Directory.Exists(_customDirectory)
                    && !DirectoryAclHelper.IsDirectoryReparsePoint(_customDirectory))
                {
                    for (int i = 0; i < config.CustomPacks.Count && _customPacks.Count < OpenRuleSet.MaxCustomSources; i++)
                    {
                        CustomRulePackManifestEntry meta = config.CustomPacks[i];
                        if (!TryLoadSingleCustomPackLocked(meta))
                        {
                            anyCustomPackLoadFailed = true;
                        }
                    }
                }
                else
                {
                    anyCustomPackLoadFailed = true;
                }
            }
        }

        _selection = BuildAndValidateSelectionLocked();

        if (migratedLegacyConfig && !anyCustomPackLoadFailed && File.Exists(_configPath))
        {
            try
            {
                TryBackupConfigBeforeMigrationLocked(migratedFromSchemaVersion);
                PersistConfigLocked();
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                LogRuleConfigLoadFailed(_logger, _configPath, ex);
            }
        }
    }

    private void ApplyMigratedBuiltInOverridesLocked(Dictionary<string, bool> rawOverrides)
    {
        var explicitV2Overrides = new Dictionary<string, bool>(StringComparer.OrdinalIgnoreCase);
        var normalizedRaw = new Dictionary<string, bool>(StringComparer.OrdinalIgnoreCase);

        foreach (KeyValuePair<string, bool> pair in rawOverrides)
        {
            normalizedRaw[pair.Key] = pair.Value;
            if (BuiltInRulePackRegistry.TryGetDescriptor(pair.Key, out RulePackDescriptor? directDesc)
                && directDesc is not null)
            {
                explicitV2Overrides[directDesc.PackId] = pair.Value;
            }
        }

        // For each v2 pack with legacy mappings (e.g., community + system -> windows-baseline),
        // evaluate ALL mapped legacy packs together using v1's implicit default-enabled (true)
        // semantics: disable the v2 pack ONLY if every mapped legacy pack was explicitly disabled.
        IReadOnlyList<RulePackDescriptor> allDescriptors = BuiltInRulePackRegistry.AllDescriptors;
        for (int i = 0; i < allDescriptors.Count; i++)
        {
            RulePackDescriptor desc = allDescriptors[i];
            if (explicitV2Overrides.ContainsKey(desc.PackId))
            {
                continue;
            }

            IReadOnlyList<string> legacyIds = BuiltInRulePackRegistry.GetLegacyPackIdsMappedTo(desc.PackId);
            if (legacyIds.Count == 0)
            {
                continue;
            }

            bool anyLegacyMentioned = false;
            bool anyLegacyEnabled = false;
            for (int j = 0; j < legacyIds.Count; j++)
            {
                if (normalizedRaw.TryGetValue(legacyIds[j], out bool explicitValue))
                {
                    anyLegacyMentioned = true;
                    anyLegacyEnabled |= explicitValue;
                }
                else
                {
                    // Legacy v1 configs only persisted non-default (false) overrides; omitted means enabled.
                    anyLegacyEnabled = true;
                }
            }

            if (anyLegacyMentioned && anyLegacyEnabled != desc.DefaultEnabled)
            {
                _builtInOverrides[desc.PackId] = anyLegacyEnabled;
            }
        }

        foreach (KeyValuePair<string, bool> pair in explicitV2Overrides)
        {
            if (BuiltInRulePackRegistry.TryGetDescriptor(pair.Key, out RulePackDescriptor? desc)
                && desc is not null
                && pair.Value != desc.DefaultEnabled)
            {
                _builtInOverrides[desc.PackId] = pair.Value;
            }
        }
    }

    private PersistedRulePackConfig? TryLoadPersistedConfigLocked()
    {
        if (!Directory.Exists(_detectionDirectory)
            || DirectoryAclHelper.IsDirectoryReparsePoint(_detectionDirectory)
            || !File.Exists(_configPath))
        {
            return null;
        }

        try
        {
            if ((File.GetAttributes(_configPath) & FileAttributes.ReparsePoint) != 0)
            {
                return null;
            }

            var info = new FileInfo(_configPath);
            if (info.Length is <= 0 or > MaxConfigFileBytes)
            {
                return null;
            }

            byte[] bytes = File.ReadAllBytes(_configPath);
            return JsonSerializer.Deserialize(bytes, RulePackConfigJsonContext.Default.PersistedRulePackConfig);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException)
        {
            LogRuleConfigLoadFailed(_logger, _configPath, ex);
            return null;
        }
    }

    private bool TryLoadSingleCustomPackLocked(CustomRulePackManifestEntry meta)
    {
        if (meta is null
            || string.IsNullOrWhiteSpace(meta.PackId)
            || string.IsNullOrWhiteSpace(meta.FileName)
            || !ResourceIdValidator.IsValidId(meta.PackId)
            || BuiltInRulePackRegistry.TryGetDescriptor(meta.PackId, out _))
        {
            return false;
        }

        string safeFileName = Path.GetFileName(meta.FileName);
        if (!string.Equals(safeFileName, meta.FileName, StringComparison.Ordinal)
            || !safeFileName.EndsWith(".json", StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        string fullPath = Path.Combine(_customDirectory, safeFileName);
        if (!ResourceIdValidator.IsPathWithinDirectory(fullPath, _customDirectory)
            || !File.Exists(fullPath))
        {
            return false;
        }

        try
        {
            if ((File.GetAttributes(fullPath) & FileAttributes.ReparsePoint) != 0)
            {
                return false;
            }

            var info = new FileInfo(fullPath);
            if (info.Length is <= 0 or > OpenRuleSet.MaxBytes)
            {
                return false;
            }

            byte[] bytes = File.ReadAllBytes(fullPath);
            OpenRuleSet parsed = OpenRuleSet.Parse(bytes, MatcherAstaRuleLayer.Custom, meta.PackId);

            var existingCustomSets = new List<OpenRuleSet>(_customPacks.Count);
            for (int i = 0; i < _customPacks.Count; i++)
            {
                existingCustomSets.Add(_customPacks[i].RuleSet);
            }

            OpenRuleSet.ValidateCustomPack(parsed, BuiltInRulePackRegistry.AllRuleSets, existingCustomSets);

            _customPacks.Add(new LoadedCustomPack(meta, parsed));
            return true;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidDataException)
        {
            LogCustomPackSkippedOnLoad(_logger, meta.PackId, ex);
            return false;
        }
    }

    private CompiledSelectionSnapshot BuildAndValidateSelectionLocked()
    {
        var activeSets = new List<OpenRuleSet>();
        var packInfos = new List<RulePackInfo>();

        IReadOnlyList<RulePackDescriptor> builtInDescriptors = BuiltInRulePackRegistry.AllDescriptors;
        for (int i = 0; i < builtInDescriptors.Count; i++)
        {
            RulePackDescriptor desc = builtInDescriptors[i];
            OpenRuleSet ruleSet = BuiltInRulePackRegistry.GetRuleSet(desc.PackId);
            bool enabled = _builtInOverrides.TryGetValue(desc.PackId, out bool overrideValue)
                ? overrideValue
                : desc.DefaultEnabled;

            if (enabled)
            {
                activeSets.Add(ruleSet);
            }

            packInfos.Add(new RulePackInfo(
                PackId: desc.PackId,
                Name: desc.Name,
                Layer: MapLayer(desc.Layer),
                IsBuiltIn: true,
                IsEnabled: enabled,
                RuleCount: desc.ActiveRuleCount,
                GraphRuleCount: desc.EnabledGraphCount,
                Description: BuildBuiltInDescription(desc),
                Version: string.Create(CultureInfo.InvariantCulture, $"v{ruleSet.Version}"),
                ImportedUtc: null,
                PreviewJson: null));
        }

        for (int i = 0; i < _customPacks.Count; i++)
        {
            LoadedCustomPack custom = _customPacks[i];
            if (custom.Metadata.Enabled)
            {
                activeSets.Add(custom.RuleSet);
            }

            packInfos.Add(new RulePackInfo(
                PackId: custom.Metadata.PackId,
                Name: custom.Metadata.Name,
                Layer: CoreAstaRuleLayer.Custom,
                IsBuiltIn: false,
                IsEnabled: custom.Metadata.Enabled,
                RuleCount: custom.RuleSet.Count,
                GraphRuleCount: custom.RuleSet.EnabledGraphCount,
                Description: null,
                Version: string.Create(CultureInfo.InvariantCulture, $"v{custom.RuleSet.Version}"),
                ImportedUtc: custom.Metadata.ImportedUtc,
                PreviewJson: null));
        }

        if (activeSets.Count > 0)
        {
            OpenRuleSet.ValidateSelection(activeSets);
        }

        long nextRevision = Interlocked.Increment(ref _selectionRevision);
        return new CompiledSelectionSnapshot(nextRevision, activeSets, packInfos);
    }

    private void TryBackupConfigBeforeMigrationLocked(int oldSchemaVersion)
    {
        if (!File.Exists(_configPath)
            || (File.GetAttributes(_configPath) & FileAttributes.ReparsePoint) != 0)
        {
            return;
        }

        string backupPath = string.Create(
            CultureInfo.InvariantCulture,
            $"{_configPath}.bak-v{Math.Max(0, oldSchemaVersion)}");
        if (!ResourceIdValidator.IsPathWithinDirectory(backupPath, _detectionDirectory)
            || File.Exists(backupPath))
        {
            return;
        }

        try
        {
            byte[] existingBytes = File.ReadAllBytes(_configPath);
            _ = SafeHostFileAccess.WriteLocalFileAtomicallyNoReparse(
                backupPath,
                existingBytes,
                overwrite: false,
                canonicalDest =>
                {
                    if (!ResourceIdValidator.IsPathWithinDirectory(canonicalDest, _detectionDirectory))
                    {
                        throw new UnauthorizedAccessException("Rule configuration backup escaped detection directory.");
                    }
                });
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            LogRuleConfigLoadFailed(_logger, backupPath, ex);
        }
    }

    private void PersistConfigLocked()
    {
        if (_loadedFutureSchemaVersion > CurrentConfigSchemaVersion)
        {
            throw new InvalidDataException(string.Create(
                CultureInfo.InvariantCulture,
                $"Rule configuration uses newer schema v{_loadedFutureSchemaVersion} (this version supports up to v{CurrentConfigSchemaVersion}); refusing to overwrite."));
        }

        EnsureDetectionDirectoriesForWrite(includeCustomDirectory: _customPacks.Count > 0);

        var customMeta = new List<CustomRulePackManifestEntry>(_customPacks.Count);
        for (int i = 0; i < _customPacks.Count; i++)
        {
            customMeta.Add(_customPacks[i].Metadata);
        }

        var config = new PersistedRulePackConfig(
            SchemaVersion: CurrentConfigSchemaVersion,
            BuiltInEnabledOverrides: new Dictionary<string, bool>(_builtInOverrides, StringComparer.OrdinalIgnoreCase),
            CustomPacks: customMeta);

        byte[] utf8 = JsonSerializer.SerializeToUtf8Bytes(
            config,
            RulePackConfigJsonContext.Default.PersistedRulePackConfig);

        _ = SafeHostFileAccess.WriteLocalFileAtomicallyNoReparse(
            _configPath,
            utf8,
            overwrite: true,
            canonicalDest =>
            {
                if (!ResourceIdValidator.IsPathWithinDirectory(canonicalDest, _detectionDirectory))
                {
                    throw new UnauthorizedAccessException("Rule configuration write escaped detection directory.");
                }
            });
    }

    private void EnsureDetectionDirectoriesForWrite(bool includeCustomDirectory)
    {
        _ = DirectoryAclHelper.EnsureAdminOnlyDirectoryAtomically(
            _detectionDirectory,
            quarantineUntrustedExisting: true,
            takeOwnershipIfExistingRealDirectory: false);

        if (includeCustomDirectory)
        {
            _ = DirectoryAclHelper.EnsureAdminOnlyDirectoryAtomically(
                _customDirectory,
                quarantineUntrustedExisting: true,
                takeOwnershipIfExistingRealDirectory: false);
        }
    }

    private string GenerateUniqueCustomPackIdLocked()
    {
        for (int attempt = 0; attempt < 16; attempt++)
        {
            string candidate = "custom-" + Guid.NewGuid().ToString("N")[..12];
            if (!BuiltInRulePackRegistry.TryGetDescriptor(candidate, out _)
                && FindCustomPackIndexLocked(candidate) < 0)
            {
                return candidate;
            }
        }

        return "custom-" + Guid.NewGuid().ToString("N");
    }

    private int FindCustomPackIndexLocked(string packId)
    {
        for (int i = 0; i < _customPacks.Count; i++)
        {
            if (string.Equals(_customPacks[i].Metadata.PackId, packId, StringComparison.OrdinalIgnoreCase))
            {
                return i;
            }
        }

        return -1;
    }

    private static RulePackInfo? FindPackInfo(IReadOnlyList<RulePackInfo> packs, string packId)
    {
        for (int i = 0; i < packs.Count; i++)
        {
            if (string.Equals(packs[i].PackId, packId, StringComparison.OrdinalIgnoreCase))
            {
                return packs[i];
            }
        }

        return null;
    }

    private static byte[] ReadBoundedBytesFromLockedHandle(
        SafeFileHandle handle,
        int expectedLength,
        int maxBytes)
    {
        int cappedCapacity = Math.Min(expectedLength, maxBytes);
        using var fs = new FileStream(handle, FileAccess.Read, bufferSize: 16384, isAsync: false);
        using var ms = new MemoryStream(cappedCapacity);
        byte[] buffer = new byte[16384];
        int totalRead = 0;

        while (true)
        {
            int read = fs.Read(buffer, 0, buffer.Length);
            if (read == 0)
            {
                break;
            }

            totalRead += read;
            if (totalRead > maxBytes)
            {
                throw new InvalidDataException($"Rule file exceeds maximum allowed size ({maxBytes} bytes).");
            }

            ms.Write(buffer, 0, read);
        }

        if (totalRead == 0)
        {
            throw new InvalidDataException("Rule file is empty.");
        }

        return ms.ToArray();
    }

    private static CoreAstaRuleLayer MapLayer(MatcherAstaRuleLayer layer) =>
        layer switch
        {
            MatcherAstaRuleLayer.Generic => CoreAstaRuleLayer.Generic,
            MatcherAstaRuleLayer.ApiHook => CoreAstaRuleLayer.ApiHook,
            MatcherAstaRuleLayer.Specific => CoreAstaRuleLayer.Specific,
            MatcherAstaRuleLayer.Custom => CoreAstaRuleLayer.Custom,
            _ => CoreAstaRuleLayer.Generic,
        };

    private static IReadOnlyList<RulePackInfo> LocalizePackInfos(
        IReadOnlyList<RulePackInfo> packs,
        string? languageCode)
    {
        if (packs.Count == 0)
        {
            return packs;
        }

        var localized = new List<RulePackInfo>(packs.Count);
        for (int i = 0; i < packs.Count; i++)
        {
            RulePackInfo pack = packs[i];
            if (pack.IsBuiltIn
                && RuleLocalizationCatalog.TryGetPackText(pack.PackId, languageCode, out LocalizedPackText? text)
                && text is not null)
            {
                localized.Add(pack with
                {
                    Name = text.Name,
                    Description = text.Description,
                });
            }
            else
            {
                localized.Add(pack);
            }
        }

        return localized;
    }

    private static string BuildBuiltInDescription(RulePackDescriptor desc)
    {
        if (!string.IsNullOrWhiteSpace(desc.Description))
        {
            return desc.Description;
        }

        return desc.Layer switch
        {
            MatcherAstaRuleLayer.Generic => "Built-in general Windows behavioral baseline rules.",
            MatcherAstaRuleLayer.ApiHook => "Built-in user-mode API hooking and evasion rules.",
            MatcherAstaRuleLayer.Specific => "Built-in multi-stage threat chain and host-verified rules.",
            _ => "Built-in detection rule pack.",
        };
    }

    private static string SanitizeDisplayName(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw))
        {
            return "Custom Rule Pack";
        }

        var sb = new StringBuilder(Math.Min(raw.Length, MaxDisplayNameChars));
        string trimmed = raw.Trim();
        for (int i = 0; i < trimmed.Length && sb.Length < MaxDisplayNameChars; i++)
        {
            char c = trimmed[i];
            if (!char.IsControl(c))
            {
                sb.Append(c);
            }
        }

        string sanitized = sb.ToString().Trim();
        return sanitized.Length > 0 ? sanitized : "Custom Rule Pack";
    }

    private static void TryDeleteFileBestEffort(string path)
    {
        try
        {
            if (File.Exists(path))
            {
                File.Delete(path);
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
        }
    }

    [LoggerMessage(
        EventId = 2611,
        Level = LogLevel.Information,
        Message = "Imported custom rule pack '{PackId}' ({RuleCount} rules, {GraphRuleCount} graphs).")]
    private static partial void LogCustomRulePackImported(
        ILogger logger,
        string packId,
        int ruleCount,
        int graphRuleCount);

    [LoggerMessage(
        EventId = 2612,
        Level = LogLevel.Information,
        Message = "Deleted custom rule pack '{PackId}'.")]
    private static partial void LogCustomRulePackDeleted(ILogger logger, string packId);

    [LoggerMessage(
        EventId = 2613,
        Level = LogLevel.Warning,
        Message = "Failed to load rule pack configuration '{ConfigPath}'; using default built-in pack selection.")]
    private static partial void LogRuleConfigLoadFailed(ILogger logger, string configPath, Exception exception);

    [LoggerMessage(
        EventId = 2614,
        Level = LogLevel.Warning,
        Message = "Skipped invalid custom rule pack '{PackId}' during startup load.")]
    private static partial void LogCustomPackSkippedOnLoad(ILogger logger, string packId, Exception exception);
}
