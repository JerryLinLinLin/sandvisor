using System.Collections.ObjectModel;
using System.Globalization;
using System.Net;
using Avalonia.Threading;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using Sandvisor.App.Localization;
using Sandvisor.App.Services;
using Sandvisor.Core.Detection;
using Sandvisor.Core.Models;
using Sandvisor.UI.Controls;

namespace Sandvisor.App.ViewModels;

public sealed partial class ModelProtocolOptionItem : ObservableObject
{
    public ModelProtocolOptionItem(ModelProtocolKind protocol)
    {
        Protocol = protocol;
    }

    public ModelProtocolKind Protocol { get; }

    public string Label => FormatProtocolName(Protocol);

    public void RefreshLocalizedText()
    {
        OnPropertyChanged(nameof(Label));
    }

    public override string ToString() => Label;

    internal static string FormatProtocolName(ModelProtocolKind protocol) => protocol switch
    {
        ModelProtocolKind.GeminiDecisions => Loc.Instance.AiModelsProtocolGeminiDecisions,
        ModelProtocolKind.OpenAiDecisions => Loc.Instance.AiModelsProtocolOpenAiDecisions,
        ModelProtocolKind.JevDecisions => Loc.Instance.AiModelsProtocolJevDecisions,
        ModelProtocolKind.OpenAiChat => Loc.Instance.AiModelsProtocolOpenAiChat,
        ModelProtocolKind.OpenAiResponses => Loc.Instance.AiModelsProtocolOpenAiResponses,
        ModelProtocolKind.AnthropicMessages => Loc.Instance.AiModelsProtocolAnthropicMessages,
        ModelProtocolKind.GeminiGenerate => Loc.Instance.AiModelsProtocolGeminiGenerate,
        _ => Loc.Instance.AiModelsProtocolBuiltinOffline,
    };
}

public sealed partial class AiModelRowViewModel : ObservableObject
{
    public AiModelRowViewModel(ModelProfileSummaryDto dto)
    {
        Profile = dto;
        IsLocalTransport = AiModelsModalViewModel.IsLocalEndpoint(dto.BaseUrl, dto.Protocol);
        if (dto.IsBuiltIn || dto.Protocol == ModelProtocolKind.BuiltinOffline)
        {
            IsVerified = true;
            StatusTooltip = Loc.Instance.AiModelsStatusVerifiedOffline;
        }
    }

    public ModelProfileSummaryDto Profile { get; }

    public string ProfileId => Profile.ProfileId;

    public string DisplayName => Profile.IsBuiltIn && Profile.Protocol == ModelProtocolKind.BuiltinOffline
        ? Loc.Instance.SettingsBuiltinOfflineModel
        : Profile.DisplayName;

    public ModelRoleKind Role => Profile.Role;

    public ModelProtocolKind Protocol => Profile.Protocol;

    public string BaseUrl => Profile.BaseUrl;

    public string ModelId => Profile.ModelId;

    public bool IsBuiltIn => Profile.IsBuiltIn || Profile.Protocol == ModelProtocolKind.BuiltinOffline;

    public bool CanModify => !IsBuiltIn;

    public bool IsLocalTransport { get; }

    public IconKind TransportIcon => IsLocalTransport ? IconKind.Monitor : IconKind.Cloud;

    public string TransportTooltip => IsBuiltIn
        ? Loc.Instance.AiModelsTransportBuiltinTooltip
        : IsLocalTransport
            ? Loc.FormatApp("AiModels.TransportLocalTooltipFormat", Profile.BaseUrl)
            : Loc.FormatApp("AiModels.TransportCloudTooltipFormat", Profile.BaseUrl);

    public IconKind RoleIcon => Role == ModelRoleKind.LiveDecision ? IconKind.Activity : IconKind.Sparkles;

    public string RoleShortLabel => Role == ModelRoleKind.LiveDecision
        ? Loc.Instance.AiModelsRoleDecisionShort
        : Loc.Instance.AiModelsRoleAnalysisShort;

    public string RoleTooltip => Loc.FormatApp(
        "AiModels.RoleProtocolTooltipFormat",
        Role == ModelRoleKind.LiveDecision
            ? Loc.Instance.AiModelsRoleDecisionFull
            : Loc.Instance.AiModelsRoleAnalysisFull,
        ModelProtocolOptionItem.FormatProtocolName(Protocol));

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(CanTest))]
    [NotifyPropertyChangedFor(nameof(ShowVerifiedDot))]
    [NotifyPropertyChangedFor(nameof(ShowFailedDot))]
    public partial bool IsTesting { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(ShowVerifiedDot))]
    public partial bool IsVerified { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(ShowFailedDot))]
    public partial bool HasTestFailure { get; set; }

    [ObservableProperty]
    public partial string? StatusTooltip { get; set; }

    public bool CanTest => !IsTesting;

    public bool ShowVerifiedDot => !IsTesting && IsVerified && !HasTestFailure;

    public bool ShowFailedDot => !IsTesting && HasTestFailure;

    public void MarkTestResult(bool success, int latencyMs, string? errorMessage)
    {
        if (success)
        {
            IsVerified = true;
            HasTestFailure = false;
            StatusTooltip = IsBuiltIn
                ? Loc.Instance.AiModelsStatusVerifiedOffline
                : Loc.FormatApp("AiModels.StatusVerifiedLatencyFormat", latencyMs);
        }
        else
        {
            IsVerified = false;
            HasTestFailure = true;
            StatusTooltip = Loc.FormatApp(
                "AiModels.StatusTestFailedFormat",
                string.IsNullOrWhiteSpace(errorMessage) ? Loc.Instance.CommonError : errorMessage);
        }
    }

    public void RefreshLocalizedText()
    {
        OnPropertyChanged(nameof(DisplayName));
        OnPropertyChanged(nameof(TransportTooltip));
        OnPropertyChanged(nameof(RoleShortLabel));
        OnPropertyChanged(nameof(RoleTooltip));
        if (IsBuiltIn)
        {
            StatusTooltip = Loc.Instance.AiModelsStatusVerifiedOffline;
        }
    }
}

public sealed partial class AiModelsModalViewModel : ObservableObject, IDisposable
{
    public const string BuiltinOfflineProfileId = "__builtin_offline__";

    private static readonly ModelProtocolOptionItem[] s_decisionProtocols =
    [
        new(ModelProtocolKind.GeminiDecisions),
        new(ModelProtocolKind.OpenAiDecisions),
        new(ModelProtocolKind.JevDecisions),
    ];

    private static readonly ModelProtocolOptionItem[] s_analysisProtocols =
    [
        new(ModelProtocolKind.OpenAiChat),
        new(ModelProtocolKind.OpenAiResponses),
        new(ModelProtocolKind.AnthropicMessages),
        new(ModelProtocolKind.GeminiGenerate),
    ];

    private readonly ISandvisorBackendClient _backend;
    private readonly ShellUiCallbacks _ui;
    private readonly Action<IReadOnlyList<ModelProfileSummaryDto>, UserAiPreferencesDto> _onSynced;
    private readonly Action _closeModal;

    private readonly Dictionary<string, (bool Verified, int LatencyMs, bool Failed, string? Error)> _testStatusById =
        new(StringComparer.OrdinalIgnoreCase);
    private List<ModelProfileSummaryDto> _lastProfiles = [];
    private UserAiPreferencesDto _loadedPreferences = new(null, null, StrictRedaction: false, ModelProxyUrl: null);
    private bool _suppressFormPresetSync;
    private bool _suppressPreferenceSideEffects;
    private bool _hasUserEditedEndpoint;
    private bool _hasUserEditedModelId;
    private int _lastFormTestLatencyMs;
    private int _loadGeneration;
    private bool _disposed;

    public AiModelsModalViewModel(
        ISandvisorBackendClient backend,
        ShellUiCallbacks ui,
        Action<IReadOnlyList<ModelProfileSummaryDto>, UserAiPreferencesDto> onSynced,
        Action closeModal)
    {
        ArgumentNullException.ThrowIfNull(backend);
        ArgumentNullException.ThrowIfNull(ui);
        ArgumentNullException.ThrowIfNull(onSynced);
        ArgumentNullException.ThrowIfNull(closeModal);

        _backend = backend;
        _ui = ui;
        _onSynced = onSynced;
        _closeModal = closeModal;

        RefreshAvailableProtocols(ModelRoleKind.AnalysisLlm, ModelProtocolKind.OpenAiChat);
    }

    public ObservableCollection<AiModelRowViewModel> Models { get; } = [];

    public ObservableCollection<ModelProtocolOptionItem> AvailableProtocols { get; } = [];

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(CanInteract))]
    [NotifyPropertyChangedFor(nameof(ShowEmptyCustomHint))]
    public partial bool IsLoading { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(CanInteract))]
    [NotifyPropertyChangedFor(nameof(CanSaveForm))]
    [NotifyPropertyChangedFor(nameof(CanTestForm))]
    public partial bool IsSaving { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(CanInteract))]
    [NotifyPropertyChangedFor(nameof(CanSaveForm))]
    [NotifyPropertyChangedFor(nameof(CanTestForm))]
    [NotifyPropertyChangedFor(nameof(FormTestButtonText))]
    public partial bool IsTestingForm { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(CanSaveProxy))]
    public partial bool IsSavingPreferences { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(ShowEmptyCustomHint))]
    public partial bool HasCustomModels { get; set; }

    public bool ShowEmptyCustomHint => !IsLoading && !HasCustomModels;

    public bool CanInteract => !IsSaving && !IsTestingForm;

    public bool CanSaveForm => !IsSaving && !IsTestingForm;

    public bool CanTestForm => !IsSaving && !IsTestingForm;

    public string FormTestButtonText => IsTestingForm
        ? Loc.Instance.AiModelsTestingConnection
        : Loc.Instance.AiModelsTestConnectionButton;

    // ---------- View Mode & Header ----------

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsShowingList))]
    [NotifyPropertyChangedFor(nameof(ModalHeaderTitle))]
    public partial bool IsEditingModelForm { get; set; }

    public bool IsShowingList => !IsEditingModelForm;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(ModalHeaderTitle))]
    [NotifyPropertyChangedFor(nameof(IsEditingExistingProfile))]
    public partial string? EditingProfileId { get; set; }

    public bool IsEditingExistingProfile => !string.IsNullOrWhiteSpace(EditingProfileId);

    public string ModalHeaderTitle => IsEditingModelForm
        ? (IsEditingExistingProfile
            ? Loc.Instance.AiModelsEditModalTitle
            : Loc.Instance.AiModelsAddModalTitle)
        : Loc.Instance.AiModelsModalTitle;

    // ---------- Add / Edit Form Fields ----------

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(FormIsCloud))]
    public partial bool FormIsLocal { get; set; }

    public bool FormIsCloud => !FormIsLocal;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(FormIsDecisionRole))]
    [NotifyPropertyChangedFor(nameof(FormModelIdPlaceholder))]
    public partial bool FormIsAnalysisRole { get; set; } = true;

    public bool FormIsDecisionRole => !FormIsAnalysisRole;

    public string FormModelIdPlaceholder => FormIsAnalysisRole
        ? Loc.Instance.AiModelsFieldModelIdPlaceholderAnalysis
        : Loc.Instance.AiModelsFieldModelIdPlaceholderDecision;

    [ObservableProperty]
    public partial ModelProtocolOptionItem? FormSelectedProtocol { get; set; }

    [ObservableProperty]
    public partial string FormDisplayName { get; set; } = string.Empty;

    [ObservableProperty]
    public partial string FormModelId { get; set; } = string.Empty;

    [ObservableProperty]
    public partial string FormEndpointUrl { get; set; } = string.Empty;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(ShowClearApiKeyOption))]
    public partial string FormApiKey { get; set; } = string.Empty;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(FormApiKeyPlaceholder))]
    [NotifyPropertyChangedFor(nameof(ShowClearApiKeyOption))]
    public partial bool FormHasStoredApiKey { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(FormApiKeyPlaceholder))]
    public partial string? FormStoredMaskedApiKey { get; set; }

    [ObservableProperty]
    public partial bool FormClearApiKey { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(FormApiKeyPasswordChar))]
    [NotifyPropertyChangedFor(nameof(FormRevealApiKeyTooltip))]
    [NotifyPropertyChangedFor(nameof(FormRevealApiKeyIcon))]
    public partial bool FormRevealApiKey { get; set; }

    [ObservableProperty]
    public partial bool FormAllowPrivateLanGateway { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasFormTestFeedback))]
    public partial string FormTestFeedback { get; set; } = string.Empty;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsFormTestError))]
    public partial bool FormTestSucceeded { get; set; }

    public bool HasFormTestFeedback => !string.IsNullOrWhiteSpace(FormTestFeedback);

    public bool IsFormTestError => HasFormTestFeedback && !FormTestSucceeded;

    public char FormApiKeyPasswordChar => FormRevealApiKey ? '\0' : '•';

    public string FormRevealApiKeyTooltip => FormRevealApiKey
        ? Loc.Instance.AiModelsHideApiKeyTooltip
        : Loc.Instance.AiModelsShowApiKeyTooltip;

    public IconKind FormRevealApiKeyIcon => FormRevealApiKey ? IconKind.Eye : IconKind.EyeOff;

    public string FormApiKeyPlaceholder => FormHasStoredApiKey && !string.IsNullOrWhiteSpace(FormStoredMaskedApiKey)
        ? Loc.FormatApp("AiModels.FieldApiKeyKeepPlaceholderFormat", FormStoredMaskedApiKey)
        : Loc.Instance.AiModelsFieldApiKeyPlaceholder;

    public bool ShowClearApiKeyOption => FormHasStoredApiKey && string.IsNullOrEmpty(FormApiKey);

    // ---------- Collapsed-By-Default Network & Privacy Disclosure ----------

    [ObservableProperty]
    public partial bool IsNetworkPrivacyExpanded { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsProxyDirty))]
    [NotifyPropertyChangedFor(nameof(CanSaveProxy))]
    public partial string ProxyUrl { get; set; } = string.Empty;

    [ObservableProperty]
    public partial bool StrictRedaction { get; set; } = false;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasProxyError))]
    public partial string ProxyErrorMessage { get; set; } = string.Empty;

    public bool HasProxyError => !string.IsNullOrWhiteSpace(ProxyErrorMessage);

    public bool IsProxyDirty => !string.Equals(
        NormalizeOptionalText(ProxyUrl),
        NormalizeOptionalText(_loadedPreferences.ModelProxyUrl),
        StringComparison.Ordinal);

    public bool CanSaveProxy => IsProxyDirty && !IsSavingPreferences;

    public async Task OpenAsync()
    {
        if (_disposed)
        {
            return;
        }

        IsEditingModelForm = false;
        IsNetworkPrivacyExpanded = false;
        ClearFormTestState();
        ProxyErrorMessage = string.Empty;

        await ReloadFromServiceAsync();
    }

    public async Task ReloadFromServiceAsync()
    {
        if (_disposed)
        {
            return;
        }

        int generation = Interlocked.Increment(ref _loadGeneration);
        IsLoading = true;
        try
        {
            Task<IpcResponse> profilesTask = _backend.ListModelProfilesAsync();
            Task<IpcResponse> prefsTask = _backend.GetUserAiPreferencesAsync();
            await Task.WhenAll(profilesTask, prefsTask);

            if (_disposed || generation != _loadGeneration)
            {
                return;
            }

            IpcResponse profilesResp = profilesTask.Result;
            IpcResponse prefsResp = prefsTask.Result;

            List<ModelProfileSummaryDto> profiles = profilesResp.Success && profilesResp.ModelProfiles?.Profiles is not null
                ? [.. profilesResp.ModelProfiles.Profiles]
                : [];
            UserAiPreferencesDto prefs = prefsResp.Success && prefsResp.UserAiPreferences is not null
                ? prefsResp.UserAiPreferences
                : _loadedPreferences;

            ApplyLoadedData(profiles, prefs);
            _onSynced(profiles, prefs);
        }
        catch (OperationCanceledException)
        {
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            AppDiagnostics.Warning("AiModels", $"Failed to load AI model profiles: {ex.Message}");
        }
        finally
        {
            if (generation == _loadGeneration)
            {
                IsLoading = false;
            }
        }
    }

    public void RefreshLocalizedText()
    {
        for (int i = 0; i < s_decisionProtocols.Length; i++)
        {
            s_decisionProtocols[i].RefreshLocalizedText();
        }

        for (int i = 0; i < s_analysisProtocols.Length; i++)
        {
            s_analysisProtocols[i].RefreshLocalizedText();
        }

        for (int i = 0; i < Models.Count; i++)
        {
            Models[i].RefreshLocalizedText();
        }

        OnPropertyChanged(nameof(ModalHeaderTitle));
        OnPropertyChanged(nameof(FormTestButtonText));
        OnPropertyChanged(nameof(FormModelIdPlaceholder));
        OnPropertyChanged(nameof(FormRevealApiKeyTooltip));
        OnPropertyChanged(nameof(FormApiKeyPlaceholder));
    }

    public void Dispose()
    {
        _disposed = true;
    }

    // ---------- Commands ----------

    [RelayCommand]
    private void Close()
    {
        if (!CanInteract)
        {
            return;
        }

        IsEditingModelForm = false;
        ProxyErrorMessage = string.Empty;
        _suppressPreferenceSideEffects = true;
        try
        {
            ProxyUrl = _loadedPreferences.ModelProxyUrl ?? string.Empty;
        }
        finally
        {
            _suppressPreferenceSideEffects = false;
        }

        _closeModal();
    }

    [RelayCommand]
    private void ToggleNetworkPrivacySection()
    {
        IsNetworkPrivacyExpanded = !IsNetworkPrivacyExpanded;
    }

    [RelayCommand]
    private void BeginAddModel()
    {
        if (!CanInteract)
        {
            return;
        }

        _suppressFormPresetSync = true;
        try
        {
            EditingProfileId = null;
            FormDisplayName = string.Empty;
            FormIsLocal = false;
            FormIsAnalysisRole = true;
            RefreshAvailableProtocols(ModelRoleKind.AnalysisLlm, ModelProtocolKind.OpenAiChat);
            FormModelId = GetDefaultModelId(ModelProtocolKind.OpenAiChat, isLocal: false);
            FormEndpointUrl = GetDefaultBaseUrl(ModelProtocolKind.OpenAiChat, isLocal: false);
            FormApiKey = string.Empty;
            FormHasStoredApiKey = false;
            FormStoredMaskedApiKey = null;
            FormClearApiKey = false;
            FormRevealApiKey = false;
            FormAllowPrivateLanGateway = false;
            ClearFormTestState();
            _hasUserEditedEndpoint = false;
            _hasUserEditedModelId = false;
        }
        finally
        {
            _suppressFormPresetSync = false;
        }

        IsEditingModelForm = true;
    }

    [RelayCommand]
    private void BeginEditModel(AiModelRowViewModel? row)
    {
        if (row is null || !row.CanModify || !CanInteract)
        {
            return;
        }

        _suppressFormPresetSync = true;
        try
        {
            EditingProfileId = row.ProfileId;
            FormDisplayName = row.Profile.DisplayName;
            FormIsLocal = row.IsLocalTransport;
            FormIsAnalysisRole = row.Role == ModelRoleKind.AnalysisLlm;
            RefreshAvailableProtocols(row.Role, row.Protocol);
            FormModelId = row.ModelId;
            FormEndpointUrl = row.BaseUrl;
            FormApiKey = string.Empty;
            FormHasStoredApiKey = row.Profile.HasApiKey;
            FormStoredMaskedApiKey = row.Profile.MaskedApiKey;
            FormClearApiKey = false;
            FormRevealApiKey = false;
            FormAllowPrivateLanGateway = row.Profile.AllowPrivateLanGateway;
            ClearFormTestState();
            _hasUserEditedEndpoint = true;
            _hasUserEditedModelId = true;
        }
        finally
        {
            _suppressFormPresetSync = false;
        }

        IsEditingModelForm = true;
    }

    [RelayCommand]
    private void CancelEditModel()
    {
        if (!CanInteract)
        {
            return;
        }

        ClearFormTestState();
        IsEditingModelForm = false;
    }

    [RelayCommand]
    private void SetFormTransport(string? mode)
    {
        bool isLocal = string.Equals(mode, "local", StringComparison.OrdinalIgnoreCase);
        if (FormIsLocal == isLocal)
        {
            return;
        }

        FormIsLocal = isLocal;
        if (!isLocal)
        {
            FormAllowPrivateLanGateway = false;
        }

        ClearFormTestState();
        ApplyPresetDefaultsIfUnedited();
    }

    [RelayCommand]
    private void SetFormRole(string? role)
    {
        bool isAnalysis = string.Equals(role, "analysis", StringComparison.OrdinalIgnoreCase);
        if (FormIsAnalysisRole == isAnalysis)
        {
            return;
        }

        FormIsAnalysisRole = isAnalysis;
        ModelRoleKind roleKind = isAnalysis ? ModelRoleKind.AnalysisLlm : ModelRoleKind.LiveDecision;
        ModelProtocolKind defaultProtocol = isAnalysis
            ? ModelProtocolKind.OpenAiChat
            : ModelProtocolKind.GeminiDecisions;
        ClearFormTestState();
        RefreshAvailableProtocols(roleKind, defaultProtocol);
        ApplyPresetDefaultsIfUnedited();
    }

    [RelayCommand]
    private void ToggleRevealApiKey()
    {
        FormRevealApiKey = !FormRevealApiKey;
    }

    [RelayCommand]
    private async Task TestExistingModelAsync(AiModelRowViewModel? row)
    {
        if (row is null || !row.CanTest)
        {
            return;
        }

        row.IsTesting = true;
        try
        {
            var request = new TestModelConnectionRequest(
                ProfileId: row.IsBuiltIn ? null : row.ProfileId,
                Role: row.Role,
                Protocol: row.Protocol,
                BaseUrl: row.IsBuiltIn ? null : row.BaseUrl,
                ModelId: row.IsBuiltIn ? null : row.ModelId,
                AllowPrivateLanGateway: row.Profile.AllowPrivateLanGateway,
                ProxyUrlOverride: null);

            IpcResponse response = await _backend.TestModelConnectionAsync(request);
            if (!response.Success)
            {
                if (IsElevationCancelled(response))
                {
                    _ui.ShowToast(Loc.Instance.AiModelsModalTitle, Loc.Instance.CommonElevationCancelled, ToastSeverity.Info);
                    return;
                }

                string err = response.ErrorMessage ?? Loc.Instance.CommonError;
                row.MarkTestResult(success: false, latencyMs: 0, errorMessage: err);
                _testStatusById[row.ProfileId] = (false, 0, true, err);
                _ui.ShowToast(
                    Loc.Instance.AiModelsModalTitle,
                    Loc.FormatApp("AiModels.ToastTestFailedFormat", row.DisplayName, err),
                    ToastSeverity.Error);
                return;
            }

            TestModelConnectionResponse? result = response.ModelConnectionTest;
            if (result is { Success: true })
            {
                row.MarkTestResult(success: true, latencyMs: result.LatencyMs, errorMessage: null);
                _testStatusById[row.ProfileId] = (true, result.LatencyMs, false, null);
                _ui.ShowInfoToast(
                    Loc.Instance.AiModelsModalTitle,
                    Loc.FormatApp("AiModels.ToastTestSuccessFormat", row.DisplayName, result.LatencyMs));
            }
            else
            {
                string diag = result?.DiagnosticMessage ?? Loc.Instance.CommonError;
                row.MarkTestResult(success: false, latencyMs: result?.LatencyMs ?? 0, errorMessage: diag);
                _testStatusById[row.ProfileId] = (false, result?.LatencyMs ?? 0, true, diag);
                _ui.ShowToast(
                    Loc.Instance.AiModelsModalTitle,
                    Loc.FormatApp("AiModels.ToastTestFailedFormat", row.DisplayName, diag),
                    ToastSeverity.Error);
            }
        }
        finally
        {
            row.IsTesting = false;
        }
    }

    [RelayCommand]
    private async Task TestModelFormConnectionAsync()
    {
        if (!CanTestForm)
        {
            return;
        }

        if (!TryValidateForm(out string? normalizedUrl, out string? normalizedModelId, out string? validationError))
        {
            _lastFormTestLatencyMs = 0;
            FormTestSucceeded = false;
            FormTestFeedback = validationError ?? Loc.Instance.CommonError;
            return;
        }

        IsTestingForm = true;
        _lastFormTestLatencyMs = 0;
        FormTestFeedback = string.Empty;
        try
        {
            ModelRoleKind role = FormIsAnalysisRole ? ModelRoleKind.AnalysisLlm : ModelRoleKind.LiveDecision;
            ModelProtocolKind protocol = FormSelectedProtocol?.Protocol
                ?? (FormIsAnalysisRole ? ModelProtocolKind.OpenAiChat : ModelProtocolKind.GeminiDecisions);
            string? explicitApiKey = string.IsNullOrWhiteSpace(FormApiKey) ? null : FormApiKey.Trim();
            string? profileIdForStoredKey = explicitApiKey is null && !FormClearApiKey ? EditingProfileId : null;

            var request = new TestModelConnectionRequest(
                ProfileId: profileIdForStoredKey,
                Role: role,
                Protocol: protocol,
                BaseUrl: normalizedUrl,
                ModelId: normalizedModelId,
                ApiKey: explicitApiKey,
                AllowPrivateLanGateway: FormAllowPrivateLanGateway,
                ProxyUrlOverride: null);

            IpcResponse response = await _backend.TestModelConnectionAsync(request);
            if (!response.Success)
            {
                if (IsElevationCancelled(response))
                {
                    _ui.ShowToast(Loc.Instance.AiModelsModalTitle, Loc.Instance.CommonElevationCancelled, ToastSeverity.Info);
                    return;
                }

                _lastFormTestLatencyMs = 0;
                FormTestSucceeded = false;
                FormTestFeedback = Loc.FormatApp(
                    "AiModels.StatusTestFailedFormat",
                    response.ErrorMessage ?? Loc.Instance.CommonError);
                return;
            }

            TestModelConnectionResponse? result = response.ModelConnectionTest;
            if (result is { Success: true })
            {
                _lastFormTestLatencyMs = result.LatencyMs;
                FormTestSucceeded = true;
                FormTestFeedback = Loc.FormatApp("AiModels.StatusVerifiedLatencyFormat", result.LatencyMs);
            }
            else
            {
                _lastFormTestLatencyMs = 0;
                FormTestSucceeded = false;
                FormTestFeedback = Loc.FormatApp(
                    "AiModels.StatusTestFailedFormat",
                    result?.DiagnosticMessage ?? Loc.Instance.CommonError);
            }
        }
        finally
        {
            IsTestingForm = false;
        }
    }

    [RelayCommand]
    private async Task SaveModelFormAsync()
    {
        if (!CanSaveForm)
        {
            return;
        }

        if (!TryValidateForm(out string? normalizedUrl, out string? normalizedModelId, out string? validationError))
        {
            FormTestSucceeded = false;
            FormTestFeedback = validationError ?? Loc.Instance.CommonError;
            return;
        }

        string displayName = string.IsNullOrWhiteSpace(FormDisplayName)
            ? normalizedModelId!
            : FormDisplayName.Trim();

        ModelRoleKind role = FormIsAnalysisRole ? ModelRoleKind.AnalysisLlm : ModelRoleKind.LiveDecision;
        ModelProtocolKind protocol = FormSelectedProtocol?.Protocol
            ?? (FormIsAnalysisRole ? ModelProtocolKind.OpenAiChat : ModelProtocolKind.GeminiDecisions);
        string? explicitApiKey = string.IsNullOrWhiteSpace(FormApiKey) ? null : FormApiKey.Trim();
        bool clearApiKey = FormHasStoredApiKey && explicitApiKey is null && FormClearApiKey;

        IsSaving = true;
        try
        {
            var request = new SaveModelProfileRequest(
                ProfileId: EditingProfileId,
                DisplayName: displayName,
                Role: role,
                Protocol: protocol,
                BaseUrl: normalizedUrl!,
                ModelId: normalizedModelId!,
                ApiKey: explicitApiKey,
                ClearApiKey: clearApiKey,
                AllowPrivateLanGateway: FormAllowPrivateLanGateway);

            IpcResponse response = await _backend.SaveModelProfileAsync(request);
            if (!response.Success)
            {
                if (IsElevationCancelled(response))
                {
                    _ui.ShowToast(Loc.Instance.AiModelsModalTitle, Loc.Instance.CommonElevationCancelled, ToastSeverity.Info);
                    return;
                }

                FormTestSucceeded = false;
                FormTestFeedback = response.ErrorMessage ?? Loc.Instance.CommonError;
                return;
            }

            if (response.ModelProfile is { } saved && FormTestSucceeded)
            {
                _testStatusById[saved.ProfileId] = (true, _lastFormTestLatencyMs, false, null);
            }

            await ReloadFromServiceAsync();
            IsEditingModelForm = false;
            _ui.ShowInfoToast(
                Loc.Instance.AiModelsModalTitle,
                Loc.FormatApp("AiModels.ToastSavedFormat", displayName));
        }
        finally
        {
            IsSaving = false;
        }
    }

    [RelayCommand]
    private async Task DeleteModelAsync(AiModelRowViewModel? row)
    {
        if (row is null || !row.CanModify || !CanInteract)
        {
            return;
        }

        IsSaving = true;
        try
        {
            IpcResponse response = await _backend.DeleteModelProfileAsync(
                new DeleteModelProfileRequest(row.ProfileId));

            if (!response.Success)
            {
                if (IsElevationCancelled(response))
                {
                    _ui.ShowToast(Loc.Instance.AiModelsModalTitle, Loc.Instance.CommonElevationCancelled, ToastSeverity.Info);
                    return;
                }

                _ui.ShowErrorDialog(response.ErrorMessage ?? Loc.Instance.CommonError);
                return;
            }

            _testStatusById.Remove(row.ProfileId);
            await ReloadFromServiceAsync();
            _ui.ShowInfoToast(
                Loc.Instance.AiModelsModalTitle,
                Loc.FormatApp("AiModels.ToastDeletedFormat", row.DisplayName));
        }
        finally
        {
            IsSaving = false;
        }
    }

    [RelayCommand]
    private async Task SaveProxyUrlAsync()
    {
        if (!CanSaveProxy)
        {
            return;
        }

        string? normalizedProxy = NormalizeOptionalText(ProxyUrl);
        if (!string.IsNullOrEmpty(normalizedProxy))
        {
            try
            {
                _ = HardenedModelHttpHandler.ValidateProxyUri(normalizedProxy, allowPrivateLanGateway: true);
            }
            catch (Exception ex) when (ex is ArgumentException or InvalidOperationException)
            {
                ProxyErrorMessage = ex.Message;
                return;
            }
        }

        ProxyErrorMessage = string.Empty;
        await SavePreferencesCoreAsync(StrictRedaction, normalizedProxy, revertStrictRedactionOnFailure: false);
    }

    partial void OnFormSelectedProtocolChanged(ModelProtocolOptionItem? value)
    {
        if (_suppressFormPresetSync || value is null)
        {
            return;
        }

        ClearFormTestState();
        ApplyPresetDefaultsIfUnedited();
    }

    partial void OnFormEndpointUrlChanged(string value)
    {
        if (!_suppressFormPresetSync)
        {
            _hasUserEditedEndpoint = true;
            ClearFormTestState();
        }
    }

    partial void OnFormModelIdChanged(string value)
    {
        if (!_suppressFormPresetSync)
        {
            _hasUserEditedModelId = true;
            ClearFormTestState();
        }
    }

    partial void OnFormApiKeyChanged(string value)
    {
        if (!_suppressFormPresetSync)
        {
            ClearFormTestState();
        }
    }

    private void ClearFormTestState()
    {
        FormTestSucceeded = false;
        FormTestFeedback = string.Empty;
        _lastFormTestLatencyMs = 0;
    }

    partial void OnProxyUrlChanged(string value)
    {
        if (!_suppressPreferenceSideEffects)
        {
            ProxyErrorMessage = string.Empty;
        }
    }

    partial void OnStrictRedactionChanged(bool value)
    {
        if (_suppressPreferenceSideEffects || _disposed)
        {
            return;
        }

        _ = SavePreferencesCoreAsync(value, NormalizeOptionalText(_loadedPreferences.ModelProxyUrl), revertStrictRedactionOnFailure: true);
    }

    private async Task SavePreferencesCoreAsync(
        bool strictRedaction,
        string? proxyUrl,
        bool revertStrictRedactionOnFailure)
    {
        IsSavingPreferences = true;
        try
        {
            var request = new SaveUserAiPreferencesRequest(
                ActiveDecisionModelProfileId: _loadedPreferences.ActiveDecisionModelProfileId,
                ActiveAnalysisModelProfileId: _loadedPreferences.ActiveAnalysisModelProfileId,
                StrictRedaction: strictRedaction,
                ModelProxyUrl: proxyUrl);

            IpcResponse response = await _backend.SaveUserAiPreferencesAsync(request);
            if (!response.Success)
            {
                if (revertStrictRedactionOnFailure)
                {
                    SetStrictRedactionWithoutSideEffects(_loadedPreferences.StrictRedaction);
                }

                if (IsElevationCancelled(response))
                {
                    _ui.ShowToast(Loc.Instance.AiModelsModalTitle, Loc.Instance.CommonElevationCancelled, ToastSeverity.Info);
                    return;
                }

                if (!revertStrictRedactionOnFailure)
                {
                    ProxyErrorMessage = response.ErrorMessage ?? Loc.Instance.CommonError;
                }
                else
                {
                    _ui.ShowErrorDialog(response.ErrorMessage ?? Loc.Instance.CommonError);
                }

                return;
            }

            UserAiPreferencesDto updated = response.UserAiPreferences
                ?? new UserAiPreferencesDto(
                    _loadedPreferences.ActiveDecisionModelProfileId,
                    _loadedPreferences.ActiveAnalysisModelProfileId,
                    strictRedaction,
                    proxyUrl);

            _loadedPreferences = updated;
            _suppressPreferenceSideEffects = true;
            try
            {
                StrictRedaction = updated.StrictRedaction;
                ProxyUrl = updated.ModelProxyUrl ?? string.Empty;
            }
            finally
            {
                _suppressPreferenceSideEffects = false;
            }

            ProxyErrorMessage = string.Empty;
            OnPropertyChanged(nameof(IsProxyDirty));
            OnPropertyChanged(nameof(CanSaveProxy));
            _onSynced(_lastProfiles, updated);
            _ui.ShowInfoToast(Loc.Instance.AiModelsModalTitle, Loc.Instance.AiModelsToastPreferencesSaved);
        }
        catch (OperationCanceledException)
        {
            if (revertStrictRedactionOnFailure)
            {
                SetStrictRedactionWithoutSideEffects(_loadedPreferences.StrictRedaction);
            }
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            AppDiagnostics.Warning("AiModels", $"Failed to save AI preferences: {ex.Message}");
            if (revertStrictRedactionOnFailure)
            {
                SetStrictRedactionWithoutSideEffects(_loadedPreferences.StrictRedaction);
                if (!_disposed)
                {
                    _ui.ShowErrorDialog(ex.Message);
                }
            }
            else
            {
                ProxyErrorMessage = ex.Message;
            }
        }
        finally
        {
            IsSavingPreferences = false;
        }
    }

    private void SetStrictRedactionWithoutSideEffects(bool value)
    {
        _suppressPreferenceSideEffects = true;
        try
        {
            StrictRedaction = value;
        }
        finally
        {
            _suppressPreferenceSideEffects = false;
        }
    }

    private void ApplyLoadedData(
        List<ModelProfileSummaryDto> profiles,
        UserAiPreferencesDto preferences)
    {
        _lastProfiles = profiles;
        _loadedPreferences = preferences;

        void ApplyOnUi()
        {
            _suppressPreferenceSideEffects = true;
            try
            {
                StrictRedaction = preferences.StrictRedaction;
                ProxyUrl = preferences.ModelProxyUrl ?? string.Empty;
            }
            finally
            {
                _suppressPreferenceSideEffects = false;
            }

            OnPropertyChanged(nameof(IsProxyDirty));
            OnPropertyChanged(nameof(CanSaveProxy));

            Models.Clear();

            bool hasBuiltInOffline = false;
            int customCount = 0;

            for (int i = 0; i < profiles.Count; i++)
            {
                ModelProfileSummaryDto dto = profiles[i];
                if (dto.IsBuiltIn || dto.Protocol == ModelProtocolKind.BuiltinOffline)
                {
                    hasBuiltInOffline = true;
                }
                else
                {
                    customCount++;
                }
            }

            if (!hasBuiltInOffline)
            {
                var builtin = new ModelProfileSummaryDto(
                    ProfileId: BuiltinOfflineProfileId,
                    DisplayName: Loc.Instance.SettingsBuiltinOfflineModel,
                    Role: ModelRoleKind.LiveDecision,
                    Protocol: ModelProtocolKind.BuiltinOffline,
                    BaseUrl: string.Empty,
                    ModelId: "deterministic",
                    HasApiKey: false,
                    MaskedApiKey: null,
                    AllowPrivateLanGateway: false,
                    TimeoutSeconds: 0,
                    MaxTokens: 0,
                    IsBuiltIn: true);
                Models.Add(new AiModelRowViewModel(builtin));
            }

            for (int i = 0; i < profiles.Count; i++)
            {
                var row = new AiModelRowViewModel(profiles[i]);
                if (_testStatusById.TryGetValue(row.ProfileId, out (bool Verified, int LatencyMs, bool Failed, string? Error) status))
                {
                    if (status.Verified)
                    {
                        row.MarkTestResult(success: true, latencyMs: status.LatencyMs, errorMessage: null);
                    }
                    else if (status.Failed)
                    {
                        row.MarkTestResult(success: false, latencyMs: status.LatencyMs, errorMessage: status.Error);
                    }
                }

                Models.Add(row);
            }

            HasCustomModels = customCount > 0;
        }

        if (Dispatcher.UIThread.CheckAccess())
        {
            ApplyOnUi();
        }
        else
        {
            Dispatcher.UIThread.Post(ApplyOnUi);
        }
    }

    private void RefreshAvailableProtocols(ModelRoleKind role, ModelProtocolKind selectProtocol)
    {
        ModelProtocolOptionItem[] source = role == ModelRoleKind.AnalysisLlm
            ? s_analysisProtocols
            : s_decisionProtocols;

        bool prevSuppress = _suppressFormPresetSync;
        _suppressFormPresetSync = true;
        try
        {
            AvailableProtocols.Clear();
            ModelProtocolOptionItem? toSelect = null;
            for (int i = 0; i < source.Length; i++)
            {
                AvailableProtocols.Add(source[i]);
                if (source[i].Protocol == selectProtocol)
                {
                    toSelect = source[i];
                }
            }

            FormSelectedProtocol = toSelect ?? AvailableProtocols[0];
        }
        finally
        {
            _suppressFormPresetSync = prevSuppress;
        }
    }

    private void ApplyPresetDefaultsIfUnedited()
    {
        if (IsEditingExistingProfile || FormSelectedProtocol is null)
        {
            return;
        }

        bool prevSuppress = _suppressFormPresetSync;
        _suppressFormPresetSync = true;
        try
        {
            if (!_hasUserEditedEndpoint)
            {
                FormEndpointUrl = GetDefaultBaseUrl(FormSelectedProtocol.Protocol, FormIsLocal);
            }

            if (!_hasUserEditedModelId)
            {
                FormModelId = GetDefaultModelId(FormSelectedProtocol.Protocol, FormIsLocal);
            }
        }
        finally
        {
            _suppressFormPresetSync = prevSuppress;
        }
    }

    private bool TryValidateForm(
        out string? normalizedUrl,
        out string? normalizedModelId,
        out string? errorMessage)
    {
        normalizedUrl = null;
        normalizedModelId = null;
        errorMessage = null;

        if (string.IsNullOrWhiteSpace(FormEndpointUrl))
        {
            errorMessage = Loc.Instance.AiModelsValidationEndpointRequired;
            return false;
        }

        if (string.IsNullOrWhiteSpace(FormModelId))
        {
            errorMessage = Loc.Instance.AiModelsValidationModelIdRequired;
            return false;
        }

        try
        {
            normalizedModelId = HardenedModelHttpHandler.ValidateModelId(FormModelId);
            HardenedModelHttpHandler.ValidateAndClassifyBaseUrl(
                FormEndpointUrl,
                FormAllowPrivateLanGateway,
                out Uri parsedUri,
                out _);
            normalizedUrl = parsedUri.AbsoluteUri.TrimEnd('/');
            return true;
        }
        catch (Exception ex) when (ex is ArgumentException or InvalidOperationException)
        {
            errorMessage = ex.Message;
            return false;
        }
    }

    internal static bool IsLocalEndpoint(string? baseUrl, ModelProtocolKind protocol)
    {
        if (protocol == ModelProtocolKind.BuiltinOffline || string.IsNullOrWhiteSpace(baseUrl))
        {
            return true;
        }

        if (!Uri.TryCreate(baseUrl.Trim(), UriKind.Absolute, out Uri? uri))
        {
            return false;
        }

        string host = uri.DnsSafeHost;
        if (string.Equals(host, "localhost", StringComparison.OrdinalIgnoreCase)
            || host.EndsWith(".localhost", StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        if (IPAddress.TryParse(host, out IPAddress? ip))
        {
            IPAddress unwrapped = HardenedModelHttpHandler.UnwrapAddress(ip);
            return IPAddress.IsLoopback(unwrapped) || HardenedModelHttpHandler.IsPrivateLanIp(unwrapped);
        }

        return false;
    }

    private static string GetDefaultBaseUrl(ModelProtocolKind protocol, bool isLocal)
    {
        if (isLocal)
        {
            return protocol switch
            {
                ModelProtocolKind.GeminiDecisions => "http://127.0.0.1:8090/v1beta",
                ModelProtocolKind.OpenAiDecisions => "http://127.0.0.1:8090/v1",
                ModelProtocolKind.JevDecisions => "http://127.0.0.1:8090/v1",
                ModelProtocolKind.OpenAiChat => "http://127.0.0.1:11434/v1",
                ModelProtocolKind.OpenAiResponses => "http://127.0.0.1:11434/v1",
                ModelProtocolKind.AnthropicMessages => "http://127.0.0.1:8080/v1",
                ModelProtocolKind.GeminiGenerate => "http://127.0.0.1:8080/v1beta",
                _ => "http://127.0.0.1:11434/v1",
            };
        }

        return protocol switch
        {
            ModelProtocolKind.GeminiDecisions => "https://generativelanguage.googleapis.com/v1beta",
            ModelProtocolKind.OpenAiDecisions => "https://api.openai.com/v1",
            ModelProtocolKind.JevDecisions => "https://api.typesafe.ai/v1",
            ModelProtocolKind.OpenAiChat => "https://api.openai.com/v1",
            ModelProtocolKind.OpenAiResponses => "https://api.openai.com/v1",
            ModelProtocolKind.AnthropicMessages => "https://api.anthropic.com/v1",
            ModelProtocolKind.GeminiGenerate => "https://generativelanguage.googleapis.com/v1beta",
            _ => "https://api.openai.com/v1",
        };
    }

    private static string GetDefaultModelId(ModelProtocolKind protocol, bool isLocal)
    {
        if (isLocal)
        {
            return protocol switch
            {
                ModelProtocolKind.GeminiDecisions
                    or ModelProtocolKind.OpenAiDecisions
                    or ModelProtocolKind.JevDecisions => "decision-small",
                _ => "qwen2.5:14b",
            };
        }

        return protocol switch
        {
            ModelProtocolKind.GeminiDecisions => "gemini-decision-2",
            ModelProtocolKind.OpenAiDecisions => "gpt-6-luna",
            ModelProtocolKind.JevDecisions => "jev-systemone",
            ModelProtocolKind.OpenAiChat => "gpt-5",
            ModelProtocolKind.OpenAiResponses => "gpt-5",
            ModelProtocolKind.AnthropicMessages => "claude-sonnet-4-6",
            ModelProtocolKind.GeminiGenerate => "gemini-3.5-flash-lite",
            _ => "gpt-5",
        };
    }

    private static string? NormalizeOptionalText(string? value)
    {
        return string.IsNullOrWhiteSpace(value) ? null : value.Trim();
    }

    private static bool IsElevationCancelled(IpcResponse response)
    {
        return string.Equals(response.ErrorCode, IpcErrorCodes.ElevationRequired, StringComparison.OrdinalIgnoreCase);
    }
}
