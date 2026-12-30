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
    private readonly List<ModelProfileSummaryDto> _loadedModelProfiles = [];
    private UserAiPreferencesDto _loadedAiPreferences = new(null, null, StrictRedaction: false, ModelProxyUrl: null);
    private bool _hasLoadedRulePacksSummary;
    private bool _hasLoadedDetectionModels;
    private int _enabledRulePackCount;
    private int _activeRuleCount;
    private int _configuredCustomModelCount;
    private int _detectionRefreshGeneration;
    private bool _suppressDetectionPreferenceSave;

    public event Action? RequestOpenRulePacksModal;

    public event Action? RequestOpenAiModelsModal;

    public event Action<UserAiPreferencesDto, IReadOnlyList<ModelProfileSummaryDto>>? DetectionAiPreferencesChanged;

    public ObservableCollection<AiModelOptionItem> DecisionModelOptions { get; } = [];

    public ObservableCollection<AiModelOptionItem> AnalysisModelOptions { get; } = [];

    [ObservableProperty]
    public partial AiModelOptionItem? SelectedDecisionModelOption { get; set; }

    [ObservableProperty]
    public partial AiModelOptionItem? SelectedAnalysisModelOption { get; set; }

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

    public string ConfiguredAiModelsSummary => _configuredCustomModelCount switch
    {
        0 => Loc.Instance.SettingsAiModelsSummaryEmpty,
        1 => Loc.Instance.SettingsAiModelsSummaryOne,
        _ => Loc.FormatApp("Settings.AiModelsSummaryFormat", _configuredCustomModelCount),
    };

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

    public Task RefreshDetectionConfigSummaryAsync()
    {
        return RefreshDetectionConfigSummaryCoreAsync(notifyListeners: true);
    }

    public async Task SelectAnalysisModelByIdAsync(string? profileId)
    {
        if (_disposed)
        {
            return;
        }

        if (!_hasLoadedDetectionModels)
        {
            await RefreshDetectionConfigSummaryCoreAsync(notifyListeners: false);
            if (_disposed)
            {
                return;
            }
        }

        string? normalizedTarget = string.IsNullOrWhiteSpace(profileId) ? null : profileId.Trim();
        await InvokeOnUiThreadAsync(() =>
        {
            if (_disposed)
            {
                return;
            }

            AiModelOptionItem? match = FindAiModelOption(AnalysisModelOptions, normalizedTarget);
            if (match is not null && !ReferenceEquals(SelectedAnalysisModelOption, match))
            {
                _suppressDetectionPreferenceSave = true;
                try
                {
                    SelectedAnalysisModelOption = match;
                }
                finally
                {
                    _suppressDetectionPreferenceSave = false;
                }
            }
        });

        await PersistAiModelSelectionAsync(
            decisionProfileId: _loadedAiPreferences.ActiveDecisionModelProfileId,
            analysisProfileId: normalizedTarget);
    }

    private async Task RefreshDetectionConfigSummaryCoreAsync(bool notifyListeners)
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
            Task<IpcResponse> profilesTask = _backend.ListModelProfilesAsync();
            Task<IpcResponse> prefsTask = _backend.GetUserAiPreferencesAsync();
            await Task.WhenAll(packsTask, profilesTask, prefsTask);

            if (_disposed || generation != _detectionRefreshGeneration)
            {
                return;
            }

            IpcResponse packsResp = packsTask.Result;
            IpcResponse profilesResp = profilesTask.Result;
            IpcResponse prefsResp = prefsTask.Result;

            if (packsResp.Success && packsResp.RulePacks is { } packsList)
            {
                ApplyDetectionRulePacks(packsList.Packs);
            }

            IReadOnlyList<ModelProfileSummaryDto>? profiles = profilesResp.Success && profilesResp.ModelProfiles?.Profiles is not null
                ? profilesResp.ModelProfiles.Profiles
                : null;
            UserAiPreferencesDto? prefs = prefsResp.Success && prefsResp.UserAiPreferences is not null
                ? prefsResp.UserAiPreferences
                : null;

            if (profiles is not null || prefs is not null)
            {
                List<ModelProfileSummaryDto> profileCopy = [.. (profiles ?? _loadedModelProfiles)];
                UserAiPreferencesDto resolvedPrefs = prefs ?? _loadedAiPreferences;
                _hasLoadedDetectionModels = true;
                await InvokeOnUiThreadAsync(() =>
                    ApplyDetectionModelsAndPreferencesOnUiThread(profileCopy, resolvedPrefs, notifyListeners));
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

    public void ApplyDetectionModelsAndPreferences(
        IReadOnlyList<ModelProfileSummaryDto> profiles,
        UserAiPreferencesDto preferences,
        bool notifyListeners = true)
    {
        ArgumentNullException.ThrowIfNull(profiles);
        ArgumentNullException.ThrowIfNull(preferences);
        if (_disposed)
        {
            return;
        }

        List<ModelProfileSummaryDto> profileCopy = [.. profiles];
        _hasLoadedDetectionModels = true;

        RunOnUiThread(() => ApplyDetectionModelsAndPreferencesOnUiThread(profileCopy, preferences, notifyListeners));
    }

    private void ApplyDetectionModelsAndPreferencesOnUiThread(
        List<ModelProfileSummaryDto> profileCopy,
        UserAiPreferencesDto preferences,
        bool notifyListeners)
    {
        if (_disposed)
        {
            return;
        }

        _loadedModelProfiles.Clear();
        _loadedModelProfiles.AddRange(profileCopy);
        _loadedAiPreferences = preferences;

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

        int customCount = 0;
        for (int i = 0; i < profileCopy.Count; i++)
        {
            ModelProfileSummaryDto dto = profileCopy[i];
            if (dto.IsBuiltIn || dto.Protocol == ModelProtocolKind.BuiltinOffline)
            {
                continue;
            }

            customCount++;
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

            SelectedDecisionModelOption = FindAiModelOption(DecisionModelOptions, preferences.ActiveDecisionModelProfileId);
            SelectedAnalysisModelOption = FindAiModelOption(AnalysisModelOptions, preferences.ActiveAnalysisModelProfileId);
        }
        finally
        {
            _suppressDetectionPreferenceSave = false;
        }

        _configuredCustomModelCount = customCount;
        OnPropertyChanged(nameof(ConfiguredAiModelsSummary));

        if (notifyListeners)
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
        OnPropertyChanged(nameof(ConfiguredAiModelsSummary));
    }

    [RelayCommand]
    private void OpenRulePacksModal()
    {
        RequestOpenRulePacksModal?.Invoke();
    }

    [RelayCommand]
    private void OpenAiModelsModal()
    {
        RequestOpenAiModelsModal?.Invoke();
    }

    partial void OnSelectedDecisionModelOptionChanged(AiModelOptionItem? value)
    {
        if (_suppressDetectionPreferenceSave || value is null || _disposed)
        {
            return;
        }

        _ = PersistAiModelSelectionAsync(
            decisionProfileId: value.ProfileId,
            analysisProfileId: _loadedAiPreferences.ActiveAnalysisModelProfileId);
    }

    partial void OnSelectedAnalysisModelOptionChanged(AiModelOptionItem? value)
    {
        if (_suppressDetectionPreferenceSave || value is null || _disposed)
        {
            return;
        }

        _ = PersistAiModelSelectionAsync(
            decisionProfileId: _loadedAiPreferences.ActiveDecisionModelProfileId,
            analysisProfileId: value.ProfileId);
    }

    private async Task PersistAiModelSelectionAsync(string? decisionProfileId, string? analysisProfileId)
    {
        if (string.Equals(decisionProfileId, _loadedAiPreferences.ActiveDecisionModelProfileId, StringComparison.OrdinalIgnoreCase)
            && string.Equals(analysisProfileId, _loadedAiPreferences.ActiveAnalysisModelProfileId, StringComparison.OrdinalIgnoreCase))
        {
            return;
        }

        try
        {
            var request = new SaveUserAiPreferencesRequest(
                ActiveDecisionModelProfileId: decisionProfileId,
                ActiveAnalysisModelProfileId: analysisProfileId,
                StrictRedaction: _loadedAiPreferences.StrictRedaction,
                ModelProxyUrl: _loadedAiPreferences.ModelProxyUrl);

            IpcResponse response = await _backend.SaveUserAiPreferencesAsync(request);
            if (_disposed)
            {
                return;
            }

            if (!response.Success)
            {
                RevertAiModelSelectionUi();

                if (string.Equals(response.ErrorCode, IpcErrorCodes.ElevationRequired, StringComparison.OrdinalIgnoreCase))
                {
                    _showToast(Loc.Instance.SettingsTitle, Loc.Instance.CommonElevationCancelled);
                }
                else
                {
                    _showErrorDialog(response.ErrorMessage ?? Loc.Instance.CommonError);
                }

                return;
            }

            UserAiPreferencesDto updated = response.UserAiPreferences
                ?? new UserAiPreferencesDto(
                    decisionProfileId,
                    analysisProfileId,
                    _loadedAiPreferences.StrictRedaction,
                    _loadedAiPreferences.ModelProxyUrl);

            _loadedAiPreferences = updated;
            RunOnUiThread(() => DetectionAiPreferencesChanged?.Invoke(_loadedAiPreferences, _loadedModelProfiles));
        }
        catch (OperationCanceledException)
        {
            RevertAiModelSelectionUi();
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            AppDiagnostics.Warning("Settings", $"Failed to save AI model selection: {ex.Message}");
            RevertAiModelSelectionUi();
            if (!_disposed)
            {
                _showErrorDialog(ex.Message);
            }
        }
    }

    private void RevertAiModelSelectionUi()
    {
        if (_disposed)
        {
            return;
        }

        RunOnUiThread(() =>
        {
            if (_disposed)
            {
                return;
            }

            _suppressDetectionPreferenceSave = true;
            try
            {
                SelectedDecisionModelOption = FindAiModelOption(DecisionModelOptions, _loadedAiPreferences.ActiveDecisionModelProfileId);
                SelectedAnalysisModelOption = FindAiModelOption(AnalysisModelOptions, _loadedAiPreferences.ActiveAnalysisModelProfileId);
            }
            finally
            {
                _suppressDetectionPreferenceSave = false;
            }

            DetectionAiPreferencesChanged?.Invoke(_loadedAiPreferences, _loadedModelProfiles);
        });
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
