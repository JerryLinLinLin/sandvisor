using System.Collections.ObjectModel;
using Avalonia.Threading;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using Sandvisor.App.Localization;
using Sandvisor.App.Services;
using Sandvisor.Core.Detection;
using Sandvisor.Core.Models;
using Sandvisor.UI.Controls;

namespace Sandvisor.App.ViewModels;

public sealed partial class AiModelOptionItem : ObservableObject
{
    public AiModelOptionItem(
        string? profileId,
        string? customDisplayName,
        ModelRoleKind role,
        bool isLocalTransport,
        string? endpointUrl = null)
    {
        ProfileId = profileId;
        CustomDisplayName = customDisplayName;
        Role = role;
        IsLocalTransport = isLocalTransport;
        EndpointUrl = endpointUrl;
    }

    public string? ProfileId { get; }

    public ModelRoleKind Role { get; }

    public bool IsBuiltIn => string.IsNullOrWhiteSpace(ProfileId);

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(DisplayName))]
    public partial string? CustomDisplayName { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(TransportIcon))]
    public partial bool IsLocalTransport { get; set; }

    [ObservableProperty]
    public partial string? EndpointUrl { get; set; }

    public IconKind TransportIcon => IsLocalTransport ? IconKind.Monitor : IconKind.Cloud;

    public string DisplayName => IsBuiltIn
        ? (Role == ModelRoleKind.LiveDecision
            ? Loc.Instance.SettingsBuiltinOfflineModel
            : Loc.Instance.SettingsBuiltinDeterministicModel)
        : (CustomDisplayName ?? ProfileId ?? string.Empty);

    public void RefreshLocalizedText()
    {
        OnPropertyChanged(nameof(DisplayName));
    }

    public override string ToString() => DisplayName;
}

public sealed partial class SettingsViewModel
{
    // Loads and saves take turns, so a slow load can never put back a choice that a save just replaced.
    private readonly SemaphoreSlim _aiModelsLock = new(1, 1);
    private readonly List<ModelProfileSummaryDto> _loadedModelProfiles = [];
    private UserAiPreferencesDto _loadedAiPreferences = new(null, null, StrictRedaction: false);
    private bool _hasLoadedRulePacksSummary;
    private bool _hasLoadedAiModels;
    private int _enabledRulePackCount;
    private int _activeRuleCount;
    private int _pendingAiPreferenceSaves;
    private int _detectionRefreshGeneration;
    private bool _suppressDetectionPreferenceSave;

    public event Action? RequestOpenRulePacksModal;

    public event Action<ModelRoleKind, bool>? RequestOpenAiModelsModal;

    public event Action<UserAiPreferencesDto, IReadOnlyList<ModelProfileSummaryDto>>? DetectionAiPreferencesChanged;

    public ObservableCollection<AiModelOptionItem> DecisionModelOptions { get; } = [];

    public ObservableCollection<AiModelOptionItem> AnalysisModelOptions { get; } = [];

    [ObservableProperty]
    public partial AiModelOptionItem? SelectedDecisionModelOption { get; set; }

    [ObservableProperty]
    public partial AiModelOptionItem? SelectedAnalysisModelOption { get; set; }

    [ObservableProperty]
    public partial bool StrictRedaction { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(DetectionRulePacksSummary))]
    public partial bool IsLoadingDetectionSummary { get; set; }

    public string DetectionRulePacksSummary
    {
        get
        {
            if (!_hasLoadedRulePacksSummary)
            {
                return IsLoadingDetectionSummary
                    ? Loc.Instance.SettingsRulePacksSummaryLoading
                    : Loc.Instance.SettingsRulePacksSummaryUnavailable;
            }

            return Loc.FormatApp("Settings.RulePacksSummaryFormat", _enabledRulePackCount, _activeRuleCount);
        }
    }

    public UserAiPreferencesDto CurrentAiPreferences => _loadedAiPreferences;

    public IReadOnlyList<ModelProfileSummaryDto> CurrentModelProfiles => _loadedModelProfiles;

    internal void InitializeDetectionDefaults()
    {
        _suppressDetectionPreferenceSave = true;
        try
        {
            var builtinDecision = new AiModelOptionItem(
                profileId: null,
                customDisplayName: null,
                role: ModelRoleKind.LiveDecision,
                isLocalTransport: true);
            DecisionModelOptions.Add(builtinDecision);
            SelectedDecisionModelOption = builtinDecision;

            var builtinAnalysis = new AiModelOptionItem(
                profileId: null,
                customDisplayName: null,
                role: ModelRoleKind.AnalysisLlm,
                isLocalTransport: true);
            AnalysisModelOptions.Add(builtinAnalysis);
            SelectedAnalysisModelOption = builtinAnalysis;
        }
        finally
        {
            _suppressDetectionPreferenceSave = false;
        }
    }

    public async Task RefreshDetectionConfigSummaryAsync()
    {
        if (_disposed)
        {
            return;
        }

        int generation = Interlocked.Increment(ref _detectionRefreshGeneration);
        IsLoadingDetectionSummary = true;
        try
        {
            Task<IpcResponse> packsTask = _backend.ListRulePacksAsync();
            await Task.WhenAll(packsTask, ReloadAiModelProfilesAsync());

            if (_disposed || generation != _detectionRefreshGeneration)
            {
                return;
            }

            IpcResponse packsResp = packsTask.Result;
            if (packsResp.Success && packsResp.RulePacks is { } packsList)
            {
                ApplyDetectionRulePacks(packsList.Packs);
            }
        }
        catch (OperationCanceledException)
        {
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            AppDiagnostics.Warning("Settings", $"Failed to refresh detection configuration summary: {ex.Message}");
        }
        finally
        {
            if (generation == _detectionRefreshGeneration)
            {
                IsLoadingDetectionSummary = false;
            }
        }
    }

    /// <summary>Reloads both model lists and the active choices. Returns the last known profiles when the load fails.</summary>
    public async Task<IReadOnlyList<ModelProfileSummaryDto>> ReloadAiModelProfilesAsync()
    {
        try
        {
            await _aiModelsLock.WaitAsync();
            try
            {
                await LoadAiModelsLockedAsync();
            }
            finally
            {
                _aiModelsLock.Release();
            }
        }
        catch (OperationCanceledException)
        {
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            AppDiagnostics.Warning("Settings", $"Failed to load AI models: {ex.Message}");
        }

        return [.. _loadedModelProfiles];
    }

    /// <summary>Makes a model the active one for its role. A null id selects the built-in model.</summary>
    public Task<bool> ActivateAiModelAsync(ModelRoleKind role, string? profileId)
    {
        string? target = string.IsNullOrWhiteSpace(profileId) ? null : profileId.Trim();
        return SaveAiPreferencesAsync(current => role == ModelRoleKind.LiveDecision
            ? current with { ActiveDecisionModelProfileId = target }
            : current with { ActiveAnalysisModelProfileId = target });
    }

    public void ApplyDetectionRulePacks(IReadOnlyList<RulePackInfo> packs)
    {
        ArgumentNullException.ThrowIfNull(packs);
        if (_disposed)
        {
            return;
        }

        int enabledPacks = 0;
        int activeRules = 0;
        for (int i = 0; i < packs.Count; i++)
        {
            if (packs[i].IsEnabled)
            {
                enabledPacks++;
                activeRules += packs[i].RuleCount;
            }
        }

        RunOnUiThread(() =>
        {
            if (_disposed)
            {
                return;
            }

            _hasLoadedRulePacksSummary = true;
            _enabledRulePackCount = enabledPacks;
            _activeRuleCount = activeRules;
            OnPropertyChanged(nameof(DetectionRulePacksSummary));
        });
    }

    private async Task<bool> LoadAiModelsLockedAsync()
    {
        if (_disposed)
        {
            return false;
        }

        Task<IpcResponse> profilesTask = _backend.ListModelProfilesAsync();
        Task<IpcResponse> prefsTask = _backend.GetUserAiPreferencesAsync();
        await Task.WhenAll(profilesTask, prefsTask);

        if (_disposed
            || profilesTask.Result is not { Success: true, ModelProfiles.Profiles: { } profiles }
            || prefsTask.Result is not { Success: true, UserAiPreferences: { } preferences })
        {
            return false;
        }

        await InvokeOnUiThreadAsync(() => ApplyAiModels(profiles, preferences));
        return true;
    }

    private void ApplyAiModels(IReadOnlyList<ModelProfileSummaryDto> profiles, UserAiPreferencesDto preferences)
    {
        if (_disposed)
        {
            return;
        }

        _loadedModelProfiles.Clear();
        _loadedModelProfiles.AddRange(profiles);
        _loadedAiPreferences = preferences;
        _hasLoadedAiModels = true;

        var desiredDecision = new List<AiModelOptionItem>
        {
            new(
                profileId: null,
                customDisplayName: null,
                role: ModelRoleKind.LiveDecision,
                isLocalTransport: true),
        };
        var desiredAnalysis = new List<AiModelOptionItem>
        {
            new(
                profileId: null,
                customDisplayName: null,
                role: ModelRoleKind.AnalysisLlm,
                isLocalTransport: true),
        };

        for (int i = 0; i < profiles.Count; i++)
        {
            ModelProfileSummaryDto dto = profiles[i];
            if (dto.IsBuiltIn || dto.Protocol == ModelProtocolKind.BuiltinOffline)
            {
                continue;
            }

            bool isLocal = AiModelsModalViewModel.IsLocalEndpoint(dto.BaseUrl, dto.Protocol);
            var item = new AiModelOptionItem(
                profileId: dto.ProfileId,
                customDisplayName: dto.DisplayName,
                role: dto.Role,
                isLocalTransport: isLocal,
                endpointUrl: dto.BaseUrl);

            if (dto.Role == ModelRoleKind.LiveDecision)
            {
                desiredDecision.Add(item);
            }
            else
            {
                desiredAnalysis.Add(item);
            }
        }

        _suppressDetectionPreferenceSave = true;
        try
        {
            ReconcileAiModelOptionsInPlace(DecisionModelOptions, desiredDecision);
            ReconcileAiModelOptionsInPlace(AnalysisModelOptions, desiredAnalysis);
        }
        finally
        {
            _suppressDetectionPreferenceSave = false;
        }

        PublishAiPreferences();
    }

    private void PublishAiPreferences()
    {
        // A queued save holds a newer choice than the loaded one. The last save to finish publishes the result.
        if (_disposed || _pendingAiPreferenceSaves > 0)
        {
            return;
        }

        _suppressDetectionPreferenceSave = true;
        try
        {
            SelectedDecisionModelOption = FindAiModelOption(DecisionModelOptions, _loadedAiPreferences.ActiveDecisionModelProfileId);
            SelectedAnalysisModelOption = FindAiModelOption(AnalysisModelOptions, _loadedAiPreferences.ActiveAnalysisModelProfileId);
            StrictRedaction = _loadedAiPreferences.StrictRedaction;
        }
        finally
        {
            _suppressDetectionPreferenceSave = false;
        }

        // After a failed first load there is nothing to share, and an empty list would clear the one Inspector loaded itself.
        if (_hasLoadedAiModels)
        {
            DetectionAiPreferencesChanged?.Invoke(_loadedAiPreferences, _loadedModelProfiles);
        }
    }

    internal void RefreshDetectionLocalizedText()
    {
        for (int i = 0; i < DecisionModelOptions.Count; i++)
        {
            DecisionModelOptions[i].RefreshLocalizedText();
        }

        for (int i = 0; i < AnalysisModelOptions.Count; i++)
        {
            AnalysisModelOptions[i].RefreshLocalizedText();
        }

        OnPropertyChanged(nameof(DetectionRulePacksSummary));
    }

    [RelayCommand]
    private void OpenRulePacksModal()
    {
        RequestOpenRulePacksModal?.Invoke();
    }

    [RelayCommand]
    private void ManageAiModels(ModelRoleKind role)
    {
        RequestOpenAiModelsModal?.Invoke(role, false);
    }

    [RelayCommand]
    private void AddAiModel(ModelRoleKind role)
    {
        RequestOpenAiModelsModal?.Invoke(role, true);
    }

    partial void OnSelectedDecisionModelOptionChanged(AiModelOptionItem? value)
    {
        if (_suppressDetectionPreferenceSave || value is null || _disposed)
        {
            return;
        }

        _ = ActivateAiModelAsync(ModelRoleKind.LiveDecision, value.ProfileId);
    }

    partial void OnSelectedAnalysisModelOptionChanged(AiModelOptionItem? value)
    {
        if (_suppressDetectionPreferenceSave || value is null || _disposed)
        {
            return;
        }

        _ = ActivateAiModelAsync(ModelRoleKind.AnalysisLlm, value.ProfileId);
    }

    partial void OnStrictRedactionChanged(bool value)
    {
        if (_suppressDetectionPreferenceSave || _disposed)
        {
            return;
        }

        _ = SaveAiPreferencesAsync(current => current with { StrictRedaction = value });
    }

    private async Task<bool> SaveAiPreferencesAsync(Func<UserAiPreferencesDto, UserAiPreferencesDto> change)
    {
        Interlocked.Increment(ref _pendingAiPreferenceSaves);
        try
        {
            await _aiModelsLock.WaitAsync();
            try
            {
                return await SaveAiPreferencesLockedAsync(change);
            }
            finally
            {
                _aiModelsLock.Release();
            }
        }
        catch (OperationCanceledException)
        {
            return false;
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            AppDiagnostics.Warning("Settings", $"Failed to save AI preferences: {ex.Message}");
            if (!_disposed)
            {
                _showErrorDialog(ex.Message);
            }

            return false;
        }
        finally
        {
            Interlocked.Decrement(ref _pendingAiPreferenceSaves);
            RunOnUiThread(PublishAiPreferences);
        }
    }

    private async Task<bool> SaveAiPreferencesLockedAsync(Func<UserAiPreferencesDto, UserAiPreferencesDto> change)
    {
        if (_disposed)
        {
            return false;
        }

        // The three choices are saved together. Saving before the first load would reset the other two.
        if (!_hasLoadedAiModels && !await LoadAiModelsLockedAsync())
        {
            _showErrorDialog(Loc.Instance.CommonError);
            return false;
        }

        UserAiPreferencesDto target = change(_loadedAiPreferences);
        if (target == _loadedAiPreferences)
        {
            return true;
        }

        IpcResponse response = await _backend.SaveUserAiPreferencesAsync(new SaveUserAiPreferencesRequest(
            target.ActiveDecisionModelProfileId,
            target.ActiveAnalysisModelProfileId,
            target.StrictRedaction));
        if (_disposed)
        {
            return false;
        }

        if (!response.Success)
        {
            if (string.Equals(response.ErrorCode, IpcErrorCodes.ElevationRequired, StringComparison.OrdinalIgnoreCase))
            {
                _showToast(Loc.Instance.SettingsTitle, Loc.Instance.CommonElevationCancelled);
            }
            else
            {
                _showErrorDialog(response.ErrorMessage ?? Loc.Instance.CommonError);
            }

            return false;
        }

        _loadedAiPreferences = response.UserAiPreferences ?? target;
        return true;
    }

    private static void ReconcileAiModelOptionsInPlace(
        ObservableCollection<AiModelOptionItem> target,
        List<AiModelOptionItem> desired)
    {
        for (int i = target.Count - 1; i >= 0; i--)
        {
            if (FindAiModelOptionIndex(desired, target[i].ProfileId) < 0)
            {
                target.RemoveAt(i);
            }
        }

        for (int i = 0; i < desired.Count; i++)
        {
            AiModelOptionItem wanted = desired[i];
            int existingIdx = FindAiModelOptionIndex(target, wanted.ProfileId);
            if (existingIdx < 0)
            {
                target.Insert(i, wanted);
            }
            else
            {
                AiModelOptionItem existing = target[existingIdx];
                existing.CustomDisplayName = wanted.CustomDisplayName;
                existing.IsLocalTransport = wanted.IsLocalTransport;
                existing.EndpointUrl = wanted.EndpointUrl;
                if (existingIdx != i && i < target.Count)
                {
                    target.Move(existingIdx, i);
                }
            }
        }
    }

    private static int FindAiModelOptionIndex(IReadOnlyList<AiModelOptionItem> list, string? profileId)
    {
        for (int i = 0; i < list.Count; i++)
        {
            if (string.Equals(list[i].ProfileId, profileId, StringComparison.OrdinalIgnoreCase))
            {
                return i;
            }
        }

        return -1;
    }

    private static AiModelOptionItem? FindAiModelOption(
        ObservableCollection<AiModelOptionItem> options,
        string? profileId)
    {
        int idx = FindAiModelOptionIndex(options, profileId);
        if (idx >= 0)
        {
            return options[idx];
        }

        return options.Count > 0 ? options[0] : null;
    }
}
