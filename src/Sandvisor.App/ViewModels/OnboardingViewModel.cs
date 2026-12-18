using System.Collections.ObjectModel;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using Sandvisor.App.Localization;
using Sandvisor.App.Services;
using Sandvisor.Core.Localization;
using Sandvisor.Core.Models;

namespace Sandvisor.App.ViewModels;

public enum OnboardingStep
{
    SelectIso = 0,
    PickEdition = 1,
    Building = 2,
    TemplateGuide = 3,
    Ready = 4,
}

public sealed partial class OnboardingBuildStepItem : ObservableObject
{
    private string? _stepKey;
    private IReadOnlyList<string>? _args;
    private string _fallbackText;

    public OnboardingBuildStepItem(
        string? stepKey,
        IReadOnlyList<string>? args,
        string fallbackText,
        bool isCompleted)
    {
        _stepKey = stepKey;
        _args = args;
        _fallbackText = fallbackText;
        IsCompleted = isCompleted;
    }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsActive))]
    public partial bool IsCompleted { get; set; }

    public bool IsActive => !IsCompleted;

    public string? StepKey => _stepKey;

    public string DisplayText => SandvisorLocalizer.FormatOrFallback(_stepKey, _args, _fallbackText);

    public void Update(string? stepKey, IReadOnlyList<string>? args, string fallbackText, bool isCompleted)
    {
        _stepKey = stepKey;
        _args = args;
        _fallbackText = fallbackText;
        IsCompleted = isCompleted;
        OnPropertyChanged(nameof(StepKey));
        OnPropertyChanged(nameof(DisplayText));
    }

    public void RefreshLocalizedText()
    {
        OnPropertyChanged(nameof(DisplayText));
    }
}

public sealed partial class OnboardingViewModel : ObservableObject, IDisposable
{
    private readonly ISandvisorBackendClient _backend;
    private readonly Func<Task> _refreshStateAsync;
    private readonly Func<bool, Task> _onExitOnboardingAsync;
    private readonly Action _toggleTheme;
    private readonly Func<bool> _isDarkTheme;
    private readonly Action<string, string> _showToast;
    private readonly Action<string> _showErrorDialog;

    private CancellationTokenSource? _buildPollCts;
    private CancellationTokenSource? _templateBuildPollCts;
    private BuildProgressInfo? _lastTemplateBuildProgress;
    private string? _activeBuildOperationId;
    private string? _handledBuildOperationId;
    private string? _activeTemplateBuildOperationId;
    private string? _handledTemplateBuildOperationId;
    private string? _builtBaseImageId;
    private string? _builtBaseImageName;
    private string? _customCreatedTemplateName;
    private int _knownTemplateCount;
    private readonly List<string> _existingBaseImageNames = [];
    private WarmStandbyStatus _standbyStatus = new(
        Enabled: true,
        Ready: false,
        TemplateId: null,
        TemplateName: null,
        ComputeSystemId: null,
        EstimatedMemoryMb: 0);
    private bool _disposed;

    public OnboardingViewModel(
        ISandvisorBackendClient backend,
        Func<Task> refreshStateAsync,
        Func<bool, Task> onExitOnboardingAsync,
        Action toggleTheme,
        Func<bool> isDarkTheme,
        Action<string, string> showToast,
        Action<string> showErrorDialog)
    {
        _backend = backend;
        _refreshStateAsync = refreshStateAsync;
        _onExitOnboardingAsync = onExitOnboardingAsync;
        _toggleTheme = toggleTheme;
        _isDarkTheme = isDarkTheme;
        _showToast = showToast;
        _showErrorDialog = showErrorDialog;

        CurrentStep = OnboardingStep.SelectIso;
        IsoPath = string.Empty;
        ImageName = string.Empty;
        IsCleanTemplateChoice = true;
        CustomTemplateName = string.Empty;
        CustomTemplateDescription = string.Empty;
        TemplateBuildTargetName = string.Empty;
        TemplateBuildProgressStage = string.Empty;
    }

    public TimeSpan BuildPollInterval { get; set; } = TimeSpan.FromMilliseconds(800);

    public ObservableCollection<IsoEditionItemViewModel> IsoEditions { get; } = [];

    public ObservableCollection<OnboardingBuildStepItem> BuildSteps { get; } = [];

    public ObservableCollection<OnboardingBuildStepItem> TemplateBuildSteps { get; } = [];

    public bool HasTemplateBuildSteps => TemplateBuildSteps.Count > 0;

    public bool IsDarkTheme => _isDarkTheme();

    public bool IsLightTheme => !IsDarkTheme;

    // ---------- Wizard Step State & 3-Segment Progress Indicator ----------

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsStepSelectIso))]
    [NotifyPropertyChangedFor(nameof(IsStepPickEdition))]
    [NotifyPropertyChangedFor(nameof(IsStepBuilding))]
    [NotifyPropertyChangedFor(nameof(IsStepTemplateGuide))]
    [NotifyPropertyChangedFor(nameof(IsStepReady))]
    [NotifyPropertyChangedFor(nameof(IsSeg1Active))]
    [NotifyPropertyChangedFor(nameof(IsSeg1Done))]
    [NotifyPropertyChangedFor(nameof(IsSeg2Active))]
    [NotifyPropertyChangedFor(nameof(IsSeg2Done))]
    [NotifyPropertyChangedFor(nameof(IsSeg3Active))]
    [NotifyPropertyChangedFor(nameof(IsSeg3Done))]
    public partial OnboardingStep CurrentStep { get; set; }

    public bool IsStepSelectIso => CurrentStep == OnboardingStep.SelectIso;

    public bool IsStepPickEdition => CurrentStep == OnboardingStep.PickEdition;

    public bool IsStepBuilding => CurrentStep == OnboardingStep.Building;

    public bool IsStepTemplateGuide => CurrentStep == OnboardingStep.TemplateGuide;

    public bool IsStepReady => CurrentStep == OnboardingStep.Ready;

    public bool IsSeg1Active => CurrentStep is OnboardingStep.SelectIso or OnboardingStep.PickEdition;

    public bool IsSeg1Done => CurrentStep is OnboardingStep.Building or OnboardingStep.TemplateGuide or OnboardingStep.Ready;

    public bool IsSeg2Active => CurrentStep == OnboardingStep.Building;

    public bool IsSeg2Done => CurrentStep is OnboardingStep.TemplateGuide or OnboardingStep.Ready;

    public bool IsSeg3Active => CurrentStep == OnboardingStep.TemplateGuide;

    public bool IsSeg3Done => CurrentStep == OnboardingStep.Ready;

    // ---------- Step 1a & 1b: ISO Inspection & Edition Picking ----------

    [ObservableProperty]
    public partial string IsoPath { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(EffectiveImageName))]
    [NotifyPropertyChangedFor(nameof(SummaryBaseImageName))]
    public partial string ImageName { get; set; }

    public string DefaultImageNamePlaceholder => LibraryViewModel.ResolveDefaultBaseImageName(
        IsoEditions,
        _existingBaseImageNames);

    public string EffectiveImageName => string.IsNullOrWhiteSpace(ImageName)
        ? DefaultImageNamePlaceholder
        : ImageName.Trim();

    public string DefaultCustomTemplateNamePlaceholder => Loc.FormatApp("Library.DefaultTemplateNameFormat", _knownTemplateCount + 1);

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsNotInspecting))]
    public partial bool IsInspecting { get; set; }

    public bool IsNotInspecting => !IsInspecting;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(CanStartBuild))]
    [NotifyPropertyChangedFor(nameof(DefaultImageNamePlaceholder))]
    [NotifyPropertyChangedFor(nameof(EffectiveImageName))]
    [NotifyPropertyChangedFor(nameof(SummaryBaseImageName))]
    public partial IsoEditionItemViewModel? SelectedEdition { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(CanStartBuild))]
    public partial bool IsBuilding { get; set; }

    public bool CanStartBuild => SelectedEdition is { IsSupportedForRail: true } && !IsBuilding;

    // ---------- Step 2: Progressive Build Checklist ----------

    [ObservableProperty]
    public partial int BuildProgressPercent { get; set; }

    // ---------- Step 3: Software Template Choice ----------

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsCustomTemplateChoice))]
    [NotifyPropertyChangedFor(nameof(TemplateStepContinueLabel))]
    public partial bool IsCleanTemplateChoice { get; set; }

    public bool IsCustomTemplateChoice => !IsCleanTemplateChoice;

    [ObservableProperty]
    public partial string CustomTemplateName { get; set; }

    [ObservableProperty]
    public partial string CustomTemplateDescription { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsNotCreatingTemplate))]
    [NotifyPropertyChangedFor(nameof(ShowTemplateBuildProgress))]
    [NotifyPropertyChangedFor(nameof(TemplateBuildProgressTitle))]
    public partial bool IsCreatingTemplate { get; set; }

    public bool IsNotCreatingTemplate => !IsCreatingTemplate;

    [ObservableProperty]
    public partial int TemplateBuildProgressPercent { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(ShowTemplateBuildProgress))]
    public partial string TemplateBuildProgressStage { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(TemplateBuildProgressTitle))]
    public partial string TemplateBuildTargetName { get; set; }

    public bool ShowTemplateBuildProgress => IsCreatingTemplate
        && (TemplateBuildSteps.Count > 0 || !string.IsNullOrWhiteSpace(TemplateBuildProgressStage));

    public string TemplateBuildProgressTitle => !string.IsNullOrWhiteSpace(TemplateBuildTargetName)
        ? Loc.FormatApp("Library.TemplateBuildProgressTitleFormat", TemplateBuildTargetName)
        : Loc.Instance.LibraryTemplateBuildProgressTitleFallback;

    public string TemplateStepContinueLabel => IsCustomTemplateChoice
        ? Loc.Instance.OnboardingCreateContinueButton
        : Loc.Instance.OnboardingContinueButton;

    // ---------- Step 4: Ready Summary ----------

    public string SummaryBaseImageName => !string.IsNullOrWhiteSpace(_builtBaseImageName)
        ? _builtBaseImageName
        : EffectiveImageName;

    public string SummaryDefaultTemplateName => !string.IsNullOrWhiteSpace(_customCreatedTemplateName)
        ? _customCreatedTemplateName
        : Loc.Instance.HomeEnvCleanSystem;

    public bool IsStandbyDotOn => _standbyStatus is { Enabled: true, Ready: true };

    public bool IsStandbyDotBlue => _standbyStatus is { Enabled: true, Ready: false, IsPreparing: true };

    public bool IsStandbyDotWarn => _standbyStatus is { Enabled: true, Ready: false, IsPreparing: false }
        && !string.IsNullOrWhiteSpace(_standbyStatus.LastError);

    public bool IsStandbyDotOff => !IsStandbyDotOn && !IsStandbyDotBlue && !IsStandbyDotWarn;

    public string SummaryStandbyText
    {
        get
        {
            if (!_standbyStatus.Enabled)
            {
                return Loc.Instance.StandbyDisabled;
            }

            if (_standbyStatus.Ready)
            {
                return Loc.Instance.StandbyReady;
            }

            if (_standbyStatus.IsPreparing)
            {
                return Loc.Instance.StandbyPreparing;
            }

            return !string.IsNullOrWhiteSpace(_standbyStatus.LastError)
                ? Loc.Instance.StandbyFailed
                : Loc.Instance.StandbyStandingBy;
        }
    }

    public void SyncFromState(
        SandvisorStateDocument state,
        WarmStandbyStatus standbyStatus,
        BuildProgressInfo? buildProgress = null,
        BuildProgressInfo? templateBuildProgress = null)
    {
        _standbyStatus = standbyStatus;
        _knownTemplateCount = state.Templates.Count;
        _existingBaseImageNames.Clear();
        for (int i = 0; i < state.BaseImages.Count; i++)
        {
            _existingBaseImageNames.Add(state.BaseImages[i].Name);
        }

        OnPropertyChanged(nameof(DefaultCustomTemplateNamePlaceholder));
        OnPropertyChanged(nameof(DefaultImageNamePlaceholder));
        OnPropertyChanged(nameof(EffectiveImageName));

        if (state.BaseImages.Count > 0)
        {
            BaseImageRecord latest = state.BaseImages[^1];
            _builtBaseImageId = latest.Id;
            _builtBaseImageName = latest.Name;
            OnPropertyChanged(nameof(SummaryBaseImageName));
        }

        if (buildProgress is { IsCompleted: false } activeBuild
            && CurrentStep is OnboardingStep.SelectIso or OnboardingStep.PickEdition)
        {
            _activeBuildOperationId = activeBuild.OperationId;
            if (string.Equals(_handledBuildOperationId, activeBuild.OperationId, StringComparison.Ordinal))
            {
                _handledBuildOperationId = null;
            }

            CurrentStep = OnboardingStep.Building;
            IsBuilding = true;
            ApplyBuildProgress(activeBuild);
            _ = PollBuildProgressAsync(activeBuild.OperationId);
        }
        else if (CurrentStep == OnboardingStep.Building && buildProgress is not null)
        {
            bool matchesActiveBuild = string.IsNullOrWhiteSpace(_activeBuildOperationId)
                || string.Equals(_activeBuildOperationId, buildProgress.OperationId, StringComparison.Ordinal);
            if (matchesActiveBuild)
            {
                ApplyBuildProgress(buildProgress);
                bool alreadyHandled = !string.IsNullOrWhiteSpace(buildProgress.OperationId)
                    && string.Equals(_handledBuildOperationId, buildProgress.OperationId, StringComparison.Ordinal);
                if (buildProgress.IsCompleted && !IsBuilding && !alreadyHandled)
                {
                    _ = HandleBuildFinishedAsync(buildProgress);
                }
            }
        }
        else if (state.BaseImages.Count > 0
            && CurrentStep is OnboardingStep.SelectIso or OnboardingStep.PickEdition
            && (buildProgress is null || (buildProgress.IsCompleted && string.IsNullOrWhiteSpace(buildProgress.ErrorMessage))))
        {
            CurrentStep = OnboardingStep.TemplateGuide;
        }

        if (CurrentStep == OnboardingStep.TemplateGuide && templateBuildProgress is not null)
        {
            if (!templateBuildProgress.IsCompleted)
            {
                if (!IsCreatingTemplate)
                {
                    IsCleanTemplateChoice = false;
                    IsCreatingTemplate = true;
                    _activeTemplateBuildOperationId = templateBuildProgress.OperationId;
                    if (string.Equals(_handledTemplateBuildOperationId, templateBuildProgress.OperationId, StringComparison.Ordinal))
                    {
                        _handledTemplateBuildOperationId = null;
                    }

                    string targetName = !string.IsNullOrWhiteSpace(templateBuildProgress.TargetName)
                        ? templateBuildProgress.TargetName
                        : CustomTemplateName.Trim();
                    TemplateBuildTargetName = targetName;
                    ApplyTemplateBuildProgress(templateBuildProgress);
                    _ = ResumeTemplateBuildPollAsync(templateBuildProgress.OperationId, targetName);
                }
                else if (string.IsNullOrWhiteSpace(_activeTemplateBuildOperationId)
                    || string.Equals(_activeTemplateBuildOperationId, templateBuildProgress.OperationId, StringComparison.Ordinal))
                {
                    ApplyTemplateBuildProgress(templateBuildProgress);
                }
            }
            else if (IsCreatingTemplate
                && _templateBuildPollCts is null
                && !string.IsNullOrWhiteSpace(_activeTemplateBuildOperationId)
                && string.Equals(_activeTemplateBuildOperationId, templateBuildProgress.OperationId, StringComparison.Ordinal)
                && !string.Equals(_handledTemplateBuildOperationId, templateBuildProgress.OperationId, StringComparison.Ordinal))
            {
                string targetName = !string.IsNullOrWhiteSpace(templateBuildProgress.TargetName)
                    ? templateBuildProgress.TargetName
                    : TemplateBuildTargetName;
                _ = HandleTemplateBuildFinishedAsync(templateBuildProgress, targetName, createdTemplate: null);
            }
        }

        OnPropertyChanged(nameof(IsStandbyDotOn));
        OnPropertyChanged(nameof(IsStandbyDotBlue));
        OnPropertyChanged(nameof(IsStandbyDotWarn));
        OnPropertyChanged(nameof(IsStandbyDotOff));
        OnPropertyChanged(nameof(SummaryStandbyText));
    }

    public void NotifyThemeChanged()
    {
        OnPropertyChanged(nameof(IsDarkTheme));
        OnPropertyChanged(nameof(IsLightTheme));
    }

    public void RefreshLocalizedText()
    {
        for (int i = 0; i < IsoEditions.Count; i++)
        {
            IsoEditions[i].RefreshLocalizedText();
        }

        for (int i = 0; i < BuildSteps.Count; i++)
        {
            BuildSteps[i].RefreshLocalizedText();
        }

        for (int i = 0; i < TemplateBuildSteps.Count; i++)
        {
            TemplateBuildSteps[i].RefreshLocalizedText();
        }

        if (_lastTemplateBuildProgress is not null && IsCreatingTemplate)
        {
            TemplateBuildProgressStage = SandvisorLocalizer.FormatOrFallback(
                _lastTemplateBuildProgress.StageKey,
                _lastTemplateBuildProgress.StageArgs,
                _lastTemplateBuildProgress.Stage);
        }

        OnPropertyChanged(nameof(TemplateBuildProgressTitle));
        OnPropertyChanged(nameof(TemplateStepContinueLabel));
        OnPropertyChanged(nameof(DefaultImageNamePlaceholder));
        OnPropertyChanged(nameof(EffectiveImageName));
        OnPropertyChanged(nameof(DefaultCustomTemplateNamePlaceholder));
        OnPropertyChanged(nameof(SummaryBaseImageName));
        OnPropertyChanged(nameof(SummaryDefaultTemplateName));
        OnPropertyChanged(nameof(SummaryStandbyText));
    }

    public async Task InspectIsoAsync(string rawPath, CancellationToken cancellationToken = default)
    {
        string path = rawPath.Trim().Trim('"');
        if (string.IsNullOrWhiteSpace(path) || IsInspecting)
        {
            return;
        }

        IsoPath = path;
        IsInspecting = true;
        try
        {
            AppDiagnostics.Debug("Onboarding", $"Inspecting ISO '{path}'.");
            IpcResponse response = await _backend.SendAsync(
                new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommands.InspectIso, Path: path),
                cancellationToken);

            if (!response.Success)
            {
                if (IsElevationRequired(response))
                {
                    AppDiagnostics.Info("Onboarding", $"InspectIso elevation prompt was cancelled for '{path}'.");
                    _showToast(Loc.Instance.LibraryTabBaseImages, Loc.Instance.CommonElevationCancelled);
                    return;
                }

                AppDiagnostics.Warning("Onboarding", $"InspectIso failed for '{path}': {response.ErrorMessage}");
                _showErrorDialog(response.ErrorMessage ?? Loc.Instance.CommonError);
                return;
            }

            IsoEditions.Clear();
            IsoEditionItemViewModel? firstSupported = null;
            if (response.IsoEditions is not null)
            {
                for (int i = 0; i < response.IsoEditions.Count; i++)
                {
                    IsoEditionInfo info = response.IsoEditions[i];
                    if (!info.IsSupportedForRail)
                    {
                        continue;
                    }

                    var edition = new IsoEditionItemViewModel(info);
                    IsoEditions.Add(edition);
                    firstSupported ??= edition;
                }
            }

            if (IsoEditions.Count == 0)
            {
                SelectEditionCore(null);
                _showErrorDialog(Loc.Instance.LibraryIsoNoSupportedEditions);
                return;
            }

            SelectEditionCore(firstSupported);
            ImageName = string.Empty;
            OnPropertyChanged(nameof(DefaultImageNamePlaceholder));
            OnPropertyChanged(nameof(EffectiveImageName));
            CurrentStep = OnboardingStep.PickEdition;
        }
        finally
        {
            IsInspecting = false;
        }
    }

    public void CancelBackgroundPolling()
    {
        _buildPollCts?.Cancel();
        _buildPollCts?.Dispose();
        _buildPollCts = null;
        IsBuilding = false;

        _templateBuildPollCts?.Cancel();
        _templateBuildPollCts?.Dispose();
        _templateBuildPollCts = null;
        ClearTemplateBuildProgress();
        IsCreatingTemplate = false;
    }

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;
        CancelBackgroundPolling();
    }

    [RelayCommand]
    private void ToggleTheme()
    {
        _toggleTheme();
    }

    [RelayCommand]
    private void ChangeIso()
    {
        CurrentStep = OnboardingStep.SelectIso;
    }

    [RelayCommand]
    private void SelectEdition(IsoEditionItemViewModel? edition)
    {
        if (edition is null || !edition.IsSupportedForRail)
        {
            return;
        }

        SelectEditionCore(edition);
    }

    [RelayCommand]
    private async Task StartBuildAsync()
    {
        if (SelectedEdition is null || !SelectedEdition.IsSupportedForRail)
        {
            _showErrorDialog(Loc.Instance.LibraryEditionRequired);
            return;
        }

        string isoPath = IsoPath.Trim().Trim('"');
        if (string.IsNullOrWhiteSpace(isoPath))
        {
            CurrentStep = OnboardingStep.SelectIso;
            return;
        }

        string name = EffectiveImageName;

        BuildSteps.Clear();
        BuildProgressPercent = 0;
        _activeBuildOperationId = null;
        IsBuilding = true;
        CurrentStep = OnboardingStep.Building;

        var request = new BuildBaseImageRequest(
            IsoPath: isoPath,
            ImageIndex: SelectedEdition.ImageIndex,
            Name: name,
            CreateDefaultTemplate: true);

        AppDiagnostics.Debug("Onboarding", $"Starting onboarding base image build '{name}' from '{isoPath}' index={SelectedEdition.ImageIndex}.");
        IpcResponse response = await _backend.SendAsync(
            new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommands.BuildBaseImage, BuildBaseImage: request));

        if (!response.Success)
        {
            IsBuilding = false;
            CurrentStep = OnboardingStep.PickEdition;
            if (IsElevationRequired(response))
            {
                AppDiagnostics.Info("Onboarding", $"BuildBaseImage elevation prompt was cancelled for '{name}'.");
                _showToast(Loc.Instance.LibraryTabBaseImages, Loc.Instance.CommonElevationCancelled);
                return;
            }

            AppDiagnostics.Warning("Onboarding", $"BuildBaseImage failed for '{name}': {response.ErrorMessage}");
            _showErrorDialog(response.ErrorMessage ?? Loc.Instance.CommonError);
            return;
        }

        if (response.BuildProgress is BuildProgressInfo initialProgress)
        {
            _activeBuildOperationId = initialProgress.OperationId;
            if (string.Equals(_handledBuildOperationId, initialProgress.OperationId, StringComparison.Ordinal))
            {
                _handledBuildOperationId = null;
            }

            ApplyBuildProgress(initialProgress);
            if (initialProgress.IsCompleted)
            {
                await HandleBuildFinishedAsync(initialProgress);
                return;
            }

            await PollBuildProgressAsync(initialProgress.OperationId);
            return;
        }

        IsBuilding = false;
        BuildProgressPercent = 100;
        await _refreshStateAsync();
        CurrentStep = OnboardingStep.TemplateGuide;
    }

    [RelayCommand]
    private void SelectCleanTemplateChoice()
    {
        IsCleanTemplateChoice = true;
    }

    [RelayCommand]
    private void SelectCustomTemplateChoice()
    {
        IsCleanTemplateChoice = false;
    }

    [RelayCommand]
    private async Task ContinueFromTemplateStepAsync()
    {
        if (IsCleanTemplateChoice)
        {
            _customCreatedTemplateName = null;
            OnPropertyChanged(nameof(SummaryDefaultTemplateName));
            CurrentStep = OnboardingStep.Ready;
            return;
        }

        if (string.IsNullOrWhiteSpace(_builtBaseImageId))
        {
            await _refreshStateAsync();
        }

        if (string.IsNullOrWhiteSpace(_builtBaseImageId))
        {
            _showErrorDialog(Loc.Instance.LibraryBaseImageRequired);
            return;
        }

        string templateName = string.IsNullOrWhiteSpace(CustomTemplateName)
            ? Loc.FormatApp("Library.DefaultTemplateNameFormat", _knownTemplateCount + 1)
            : CustomTemplateName.Trim();

        IsCreatingTemplate = true;
        _activeTemplateBuildOperationId = null;
        ClearTemplateBuildProgress();
        TemplateBuildTargetName = templateName;
        try
        {
            var createReq = new CreateTemplateRequest(
                Name: templateName,
                Description: CustomTemplateDescription.Trim(),
                BaseImageId: _builtBaseImageId);

            IpcResponse response = await _backend.SendAsync(
                new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommands.CreateTemplate, CreateTemplate: createReq));

            if (!response.Success)
            {
                if (IsElevationRequired(response))
                {
                    AppDiagnostics.Info("Onboarding", $"CreateTemplate elevation prompt was cancelled for '{templateName}'.");
                    _showToast(Loc.Instance.LibraryTabTemplates, Loc.Instance.CommonElevationCancelled);
                    return;
                }

                AppDiagnostics.Warning("Onboarding", $"CreateTemplate failed for '{templateName}': {response.ErrorMessage}");
                _showErrorDialog(response.ErrorMessage ?? Loc.Instance.CommonError);
                return;
            }

            if (response.TemplateBuildProgress is BuildProgressInfo initialProgress)
            {
                _activeTemplateBuildOperationId = initialProgress.OperationId;
                if (string.Equals(_handledTemplateBuildOperationId, initialProgress.OperationId, StringComparison.Ordinal))
                {
                    _handledTemplateBuildOperationId = null;
                }

                string targetName = !string.IsNullOrWhiteSpace(initialProgress.TargetName)
                    ? initialProgress.TargetName
                    : templateName;
                TemplateBuildTargetName = targetName;
                ApplyTemplateBuildProgress(initialProgress);

                if (initialProgress.IsCompleted)
                {
                    await HandleTemplateBuildFinishedAsync(initialProgress, targetName, response.Template);
                    return;
                }

                await PollTemplateBuildProgressAsync(initialProgress.OperationId, targetName);
                return;
            }

            _customCreatedTemplateName = response.Template?.Name ?? templateName;
            await _refreshStateAsync();
            OnPropertyChanged(nameof(SummaryDefaultTemplateName));
            CurrentStep = OnboardingStep.Ready;
        }
        finally
        {
            ClearTemplateBuildProgress();
            IsCreatingTemplate = false;
        }
    }

    [RelayCommand]
    private async Task FinishOnboardingAsync()
    {
        CancelBackgroundPolling();
        await _onExitOnboardingAsync(false);
    }

    [RelayCommand]
    private async Task SkipOnboardingAsync()
    {
        CancelBackgroundPolling();
        await _onExitOnboardingAsync(true);
    }

    private void SelectEditionCore(IsoEditionItemViewModel? selected)
    {
        SelectedEdition = selected;
        for (int i = 0; i < IsoEditions.Count; i++)
        {
            IsoEditions[i].IsSelected = ReferenceEquals(IsoEditions[i], selected);
        }
    }

    private async Task PollBuildProgressAsync(string operationId)
    {
        _buildPollCts?.Cancel();
        _buildPollCts?.Dispose();
        _buildPollCts = new CancellationTokenSource();
        CancellationToken ct = _buildPollCts.Token;

        try
        {
            while (!ct.IsCancellationRequested)
            {
                await Task.Delay(BuildPollInterval, ct);
                IpcResponse pollResponse = await _backend.SendAsync(
                    new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommands.GetBuildProgress, Name: operationId),
                    ct);

                if (!pollResponse.Success)
                {
                    AppDiagnostics.Warning("Onboarding", $"GetBuildProgress failed for op='{operationId}': {pollResponse.ErrorMessage}");
                    IsBuilding = false;
                    CurrentStep = OnboardingStep.PickEdition;
                    _showErrorDialog(pollResponse.ErrorMessage ?? Loc.Instance.CommonError);
                    return;
                }

                if (pollResponse.BuildProgress is BuildProgressInfo progress)
                {
                    ApplyBuildProgress(progress);
                    if (progress.IsCompleted)
                    {
                        await HandleBuildFinishedAsync(progress);
                        return;
                    }
                }
            }
        }
        catch (OperationCanceledException)
        {
        }
        finally
        {
            IsBuilding = false;
        }
    }

    private async Task HandleBuildFinishedAsync(BuildProgressInfo progress)
    {
        if (!string.IsNullOrWhiteSpace(progress.OperationId))
        {
            if (string.Equals(_handledBuildOperationId, progress.OperationId, StringComparison.Ordinal))
            {
                return;
            }

            _handledBuildOperationId = progress.OperationId;
        }

        _activeBuildOperationId = null;
        IsBuilding = false;
        if (!string.IsNullOrWhiteSpace(progress.ErrorMessage))
        {
            AppDiagnostics.Error("Onboarding", $"Onboarding build op='{progress.OperationId}' failed: {progress.ErrorMessage}");
            CurrentStep = OnboardingStep.PickEdition;
            _showErrorDialog(progress.ErrorMessage);
            return;
        }

        AppDiagnostics.Debug("Onboarding", $"Onboarding build op='{progress.OperationId}' completed.");

        BuildProgressPercent = 100;
        CurrentStep = OnboardingStep.TemplateGuide;
        await _refreshStateAsync();
        OnPropertyChanged(nameof(SummaryBaseImageName));
    }

    public void ApplyBuildProgress(BuildProgressInfo progress)
    {
        BuildProgressPercent = Math.Clamp(progress.PercentComplete, 0, 100);

        List<(string? Key, IReadOnlyList<string>? Args, string Fallback, bool IsCompleted)> desired = [];
        HashSet<string> completedKeys = new(StringComparer.OrdinalIgnoreCase);

        if (progress.CompletedSteps is { Count: > 0 } completedSteps)
        {
            for (int i = 0; i < completedSteps.Count; i++)
            {
                BuildStepProgress step = completedSteps[i];
                if (!string.IsNullOrWhiteSpace(step.StepKey))
                {
                    completedKeys.Add(step.StepKey);
                }

                desired.Add((step.StepKey, step.Args, step.Label, true));
            }
        }

        // Progressive checklist invariant: render ONLY completed steps + the ONE active step.
        // Never list future unreached steps!
        if (!progress.IsCompleted
            && (!string.IsNullOrWhiteSpace(progress.StageKey) || !string.IsNullOrWhiteSpace(progress.Stage)))
        {
            bool alreadyCompleted = !string.IsNullOrWhiteSpace(progress.StageKey)
                && completedKeys.Contains(progress.StageKey);
            if (!alreadyCompleted)
            {
                desired.Add((progress.StageKey, progress.StageArgs, progress.Stage, false));
            }
        }

        for (int i = 0; i < desired.Count; i++)
        {
            (string? key, IReadOnlyList<string>? args, string fallback, bool isCompleted) = desired[i];
            if (i < BuildSteps.Count)
            {
                BuildSteps[i].Update(key, args, fallback, isCompleted);
            }
            else
            {
                BuildSteps.Add(new OnboardingBuildStepItem(key, args, fallback, isCompleted));
            }
        }

        while (BuildSteps.Count > desired.Count)
        {
            BuildSteps.RemoveAt(BuildSteps.Count - 1);
        }
    }

    public void ApplyTemplateBuildProgress(BuildProgressInfo progress)
    {
        _lastTemplateBuildProgress = progress;
        if (!string.IsNullOrWhiteSpace(progress.TargetName))
        {
            TemplateBuildTargetName = progress.TargetName;
        }

        TemplateBuildProgressPercent = Math.Clamp(progress.PercentComplete, 0, 100);
        TemplateBuildProgressStage = SandvisorLocalizer.FormatOrFallback(
            progress.StageKey,
            progress.StageArgs,
            progress.Stage);

        List<(string? Key, IReadOnlyList<string>? Args, string Fallback, bool IsCompleted)> desired = [];
        HashSet<string> completedKeys = new(StringComparer.OrdinalIgnoreCase);

        if (progress.CompletedSteps is { Count: > 0 } completedSteps)
        {
            for (int i = 0; i < completedSteps.Count; i++)
            {
                BuildStepProgress step = completedSteps[i];
                if (!string.IsNullOrWhiteSpace(step.StepKey))
                {
                    completedKeys.Add(step.StepKey);
                }

                desired.Add((step.StepKey, step.Args, step.Label, true));
            }
        }

        if (!progress.IsCompleted
            && (!string.IsNullOrWhiteSpace(progress.StageKey) || !string.IsNullOrWhiteSpace(progress.Stage)))
        {
            bool alreadyCompleted = !string.IsNullOrWhiteSpace(progress.StageKey)
                && completedKeys.Contains(progress.StageKey);
            if (!alreadyCompleted)
            {
                desired.Add((progress.StageKey, progress.StageArgs, progress.Stage, false));
            }
        }

        for (int i = 0; i < desired.Count; i++)
        {
            (string? key, IReadOnlyList<string>? args, string fallback, bool isCompleted) = desired[i];
            if (i < TemplateBuildSteps.Count)
            {
                TemplateBuildSteps[i].Update(key, args, fallback, isCompleted);
            }
            else
            {
                TemplateBuildSteps.Add(new OnboardingBuildStepItem(key, args, fallback, isCompleted));
            }
        }

        while (TemplateBuildSteps.Count > desired.Count)
        {
            TemplateBuildSteps.RemoveAt(TemplateBuildSteps.Count - 1);
        }

        OnPropertyChanged(nameof(HasTemplateBuildSteps));
        OnPropertyChanged(nameof(ShowTemplateBuildProgress));
        OnPropertyChanged(nameof(TemplateBuildProgressTitle));
    }

    private async Task ResumeTemplateBuildPollAsync(string operationId, string fallbackTargetName)
    {
        try
        {
            await PollTemplateBuildProgressAsync(operationId, fallbackTargetName);
        }
        finally
        {
            ClearTemplateBuildProgress();
            IsCreatingTemplate = false;
        }
    }

    private async Task PollTemplateBuildProgressAsync(string operationId, string fallbackTargetName)
    {
        var cts = new CancellationTokenSource();
        _templateBuildPollCts?.Cancel();
        _templateBuildPollCts?.Dispose();
        _templateBuildPollCts = cts;
        CancellationToken ct = cts.Token;

        try
        {
            while (!ct.IsCancellationRequested)
            {
                await Task.Delay(BuildPollInterval, ct);
                IpcResponse pollResponse = await _backend.SendAsync(
                    new IpcRequest(
                        Guid.NewGuid().ToString("N"),
                        IpcCommands.GetTemplateBuildProgress,
                        Name: operationId),
                    ct);

                if (!pollResponse.Success)
                {
                    AppDiagnostics.Warning("Onboarding", $"GetTemplateBuildProgress failed for op='{operationId}': {pollResponse.ErrorMessage}");
                    _showErrorDialog(pollResponse.ErrorMessage ?? Loc.Instance.CommonError);
                    return;
                }

                if (pollResponse.TemplateBuildProgress is BuildProgressInfo progress)
                {
                    ApplyTemplateBuildProgress(progress);
                    if (progress.IsCompleted)
                    {
                        await HandleTemplateBuildFinishedAsync(progress, fallbackTargetName, pollResponse.Template);
                        return;
                    }
                }
                else
                {
                    await _refreshStateAsync();
                    return;
                }
            }
        }
        catch (OperationCanceledException)
        {
        }
        finally
        {
            if (ReferenceEquals(_templateBuildPollCts, cts))
            {
                _templateBuildPollCts = null;
            }

            cts.Dispose();
        }
    }

    private async Task HandleTemplateBuildFinishedAsync(
        BuildProgressInfo progress,
        string fallbackTargetName,
        SoftwareTemplateRecord? createdTemplate)
    {
        if (!string.IsNullOrWhiteSpace(progress.OperationId))
        {
            if (string.Equals(_handledTemplateBuildOperationId, progress.OperationId, StringComparison.Ordinal))
            {
                return;
            }

            _handledTemplateBuildOperationId = progress.OperationId;
        }

        _activeTemplateBuildOperationId = null;

        bool isCanceled = string.Equals(progress.StageKey, "BuildStep.TemplateCanceled", StringComparison.OrdinalIgnoreCase)
            || string.Equals(progress.StageKey, "BuildStep.Canceled", StringComparison.OrdinalIgnoreCase);

        if (isCanceled)
        {
            AppDiagnostics.Info("Onboarding", $"Onboarding template build op='{progress.OperationId}' canceled.");
            return;
        }

        if (!string.IsNullOrWhiteSpace(progress.ErrorMessage))
        {
            AppDiagnostics.Error("Onboarding", $"Onboarding template build op='{progress.OperationId}' failed: {progress.ErrorMessage}");
            _showErrorDialog(progress.ErrorMessage);
            return;
        }

        AppDiagnostics.Debug("Onboarding", $"Onboarding template build op='{progress.OperationId}' completed.");
        TemplateBuildProgressPercent = 100;
        _customCreatedTemplateName = createdTemplate?.Name
            ?? (!string.IsNullOrWhiteSpace(progress.TargetName) ? progress.TargetName : fallbackTargetName);
        CurrentStep = OnboardingStep.Ready;
        await _refreshStateAsync();
        OnPropertyChanged(nameof(SummaryDefaultTemplateName));
    }

    private void ClearTemplateBuildProgress()
    {
        _lastTemplateBuildProgress = null;
        TemplateBuildProgressPercent = 0;
        TemplateBuildProgressStage = string.Empty;
        TemplateBuildTargetName = string.Empty;
        TemplateBuildSteps.Clear();
        OnPropertyChanged(nameof(HasTemplateBuildSteps));
        OnPropertyChanged(nameof(ShowTemplateBuildProgress));
        OnPropertyChanged(nameof(TemplateBuildProgressTitle));
    }

    private static bool IsElevationRequired(IpcResponse response)
    {
        return string.Equals(response.ErrorCode, IpcErrorCodes.ElevationRequired, StringComparison.OrdinalIgnoreCase);
    }
}
