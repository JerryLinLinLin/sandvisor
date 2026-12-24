using System.Collections.ObjectModel;
using System.ComponentModel;
using System.Diagnostics;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using Sandvisor.App.Localization;
using Sandvisor.App.Services;
using Sandvisor.Core.Diagnostics;
using Sandvisor.Core.Localization;
using Sandvisor.Core.Models;
using Sandvisor.Core.Updates;

namespace Sandvisor.App.ViewModels;

public enum OnboardingStep
{
    UpdateCheck = -2,
    EnvironmentSetup = -1,
    SelectIso = 0,
    PickEdition = 1,
    Building = 2,
    TemplateGuide = 3,
    BuildingTemplate = 4,
    Ready = 5,
}

public enum OnboardingUpdateSubState
{
    Checking = 0,
    Available = 1,
    Downloading = 2,
    Error = 3,
}

public enum EnvSetupSubState
{
    AutoFix = 0,
    Enabling = 1,
    RebootRequired = 2,
    ManualBios = 3,
    ManualNested = 4,
    ManualRepair = 5,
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
    public const string MicrosoftWindows11DownloadUrl = "https://www.microsoft.com/software-download/windows11";

    private readonly ISandvisorBackendClient _backend;
    private readonly Func<Task> _refreshStateAsync;
    private readonly Func<bool, NavigationSection, Task> _onExitOnboardingAsync;
    private readonly Action _toggleTheme;
    private readonly Func<bool> _isDarkTheme;
    private readonly Action<string, string> _showToast;
    private readonly Action<string> _showErrorDialog;
    private readonly Action? _dismissEnvironmentStepForSession;
    private readonly Action<ModalDialogViewModel>? _showDialog;
    private readonly Action? _closeDialog;
    private readonly Func<CancellationToken, Task<UpdateStateSnapshot>>? _refreshUpdateStatusAsync;
    private readonly Func<bool, CancellationToken, Task<UpdateStateSnapshot>>? _checkForOnboardingUpdateAsync;
    private readonly Func<Task<UpdateStateSnapshot>>? _downloadUpdateAsync;
    private readonly Func<Task>? _cancelUpdateDownloadAsync;
    private readonly Func<bool, Task<UpdateApplyLaunchResult?>>? _applyUpdateAndRestartAsync;
    private readonly Action? _advanceFromUpdateCheck;

    private CancellationTokenSource? _buildPollCts;
    private CancellationTokenSource? _templateBuildPollCts;
    private CancellationTokenSource? _envRemediationPollCts;
    private CancellationTokenSource? _updateCheckCts;
    private int _pollingGeneration;
    private int _updateCheckGeneration;
    private bool _isRunningInitialUpdateCheck;
    private bool _wasJustUpdatedThisSession;
    private bool _autoApplyWhenReady;
    private bool _isAwaitingOnboardingDownload;
    private bool _isApplyingOnboardingUpdate;
    private UpdateStateSnapshot _updateSnapshot = new(
        Phase: UpdatePhase.Idle,
        Channel: UpdateChannel.Stable,
        AutoCheckEnabled: true,
        AutoDownloadEnabled: true,
        CurrentVersion: SettingsViewModel.ResolveCurrentVersionNumber());
    private HostPrerequisiteReport? _hostPrerequisites;
    private string? _activeEnvRemediationOpId;
    private string? _handledEnvRemediationOpId;
    private bool _isStartingEnvRemediation;
    private bool _isFinishingEnvRemediation;
    private BuildProgressInfo? _lastTemplateBuildProgress;
    private string? _activeBuildOperationId;
    private string? _handledBuildOperationId;
    private string? _activeTemplateBuildOperationId;
    private string? _handledTemplateBuildOperationId;
    private string? _builtBaseImageId;
    private string? _builtBaseImageName;
    private string? _customCreatedTemplateName;
    private bool _hasCompatibleSealedTemplate;
    private int _knownTemplateCount;
    private readonly List<string> _existingBaseImageNames = [];
    private readonly List<string> _existingTemplateNames = [];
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
        Func<bool, NavigationSection, Task> onExitOnboardingAsync,
        Action toggleTheme,
        Func<bool> isDarkTheme,
        Action<string, string> showToast,
        Action<string> showErrorDialog,
        Action? dismissEnvironmentStepForSession = null,
        Action<ModalDialogViewModel>? showDialog = null,
        Action? closeDialog = null,
        Func<CancellationToken, Task<UpdateStateSnapshot>>? refreshUpdateStatusAsync = null,
        Func<bool, CancellationToken, Task<UpdateStateSnapshot>>? checkForOnboardingUpdateAsync = null,
        Func<Task<UpdateStateSnapshot>>? downloadUpdateAsync = null,
        Func<Task>? cancelUpdateDownloadAsync = null,
        Func<bool, Task<UpdateApplyLaunchResult?>>? applyUpdateAndRestartAsync = null,
        Action? advanceFromUpdateCheck = null)
    {
        _backend = backend;
        _refreshStateAsync = refreshStateAsync;
        _onExitOnboardingAsync = onExitOnboardingAsync;
        _toggleTheme = toggleTheme;
        _isDarkTheme = isDarkTheme;
        _showToast = showToast;
        _showErrorDialog = showErrorDialog;
        _dismissEnvironmentStepForSession = dismissEnvironmentStepForSession;
        _showDialog = showDialog;
        _closeDialog = closeDialog;
        _refreshUpdateStatusAsync = refreshUpdateStatusAsync;
        _checkForOnboardingUpdateAsync = checkForOnboardingUpdateAsync;
        _downloadUpdateAsync = downloadUpdateAsync;
        _cancelUpdateDownloadAsync = cancelUpdateDownloadAsync;
        _applyUpdateAndRestartAsync = applyUpdateAndRestartAsync;
        _advanceFromUpdateCheck = advanceFromUpdateCheck;

        CurrentStep = OnboardingStep.SelectIso;
        UpdateSubState = OnboardingUpdateSubState.Checking;
        OnboardingUpdateErrorMessage = string.Empty;
        EnvSubState = EnvSetupSubState.AutoFix;
        EnvRemediationErrorMessage = string.Empty;
        IsoPath = string.Empty;
        ImageName = string.Empty;
        IsCleanTemplateChoice = true;
        CustomTemplateName = string.Empty;
        CustomTemplateDescription = string.Empty;
        TemplateBuildTargetName = string.Empty;
        TemplateBuildProgressStage = string.Empty;
    }

    public TimeSpan BuildPollInterval { get; set; } = TimeSpan.FromMilliseconds(800);

    public TimeSpan EnvRemediationPollInterval { get; set; } = TimeSpan.FromMilliseconds(500);

    public TimeSpan UpdateCheckTimeout { get; set; } = TimeSpan.FromSeconds(4);

    public TimeSpan UpdateRetryCheckTimeout { get; set; } = TimeSpan.FromSeconds(10);

    internal Action<string>? OpenExternalUrlOverride { get; set; }

    public ObservableCollection<IsoEditionItemViewModel> IsoEditions { get; } = [];

    public ObservableCollection<OnboardingBuildStepItem> EnvRemediationSteps { get; } = [];

    public ObservableCollection<OnboardingBuildStepItem> BuildSteps { get; } = [];

    public ObservableCollection<OnboardingBuildStepItem> TemplateBuildSteps { get; } = [];

    public bool HasTemplateBuildSteps => TemplateBuildSteps.Count > 0;

    public bool IsDarkTheme => _isDarkTheme();

    public bool IsLightTheme => !IsDarkTheme;

    // ---------- Wizard Step State & Dynamic 3/4-Segment Progress Indicator ----------

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsSeg1Active))]
    [NotifyPropertyChangedFor(nameof(IsSeg1Done))]
    [NotifyPropertyChangedFor(nameof(IsSeg2Active))]
    [NotifyPropertyChangedFor(nameof(IsSeg2Done))]
    [NotifyPropertyChangedFor(nameof(IsSeg3Active))]
    [NotifyPropertyChangedFor(nameof(IsSeg3Done))]
    [NotifyPropertyChangedFor(nameof(IsSeg4Active))]
    [NotifyPropertyChangedFor(nameof(IsSeg4Done))]
    public partial bool ShowEnvironmentStep { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(ShowStepper))]
    public partial bool IsEnvironmentOnlyMode { get; set; }

    public bool ShowStepper => !IsEnvironmentOnlyMode && CurrentStep != OnboardingStep.UpdateCheck;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(ShowStepper))]
    [NotifyPropertyChangedFor(nameof(IsStepUpdateCheck))]
    [NotifyPropertyChangedFor(nameof(IsStepEnvironmentSetup))]
    [NotifyPropertyChangedFor(nameof(IsStepSelectIso))]
    [NotifyPropertyChangedFor(nameof(IsStepPickEdition))]
    [NotifyPropertyChangedFor(nameof(IsStepBuilding))]
    [NotifyPropertyChangedFor(nameof(IsStepTemplateGuide))]
    [NotifyPropertyChangedFor(nameof(IsStepBuildingTemplate))]
    [NotifyPropertyChangedFor(nameof(IsStepReady))]
    [NotifyPropertyChangedFor(nameof(ShowSkipButton))]
    [NotifyPropertyChangedFor(nameof(IsSeg1Active))]
    [NotifyPropertyChangedFor(nameof(IsSeg1Done))]
    [NotifyPropertyChangedFor(nameof(IsSeg2Active))]
    [NotifyPropertyChangedFor(nameof(IsSeg2Done))]
    [NotifyPropertyChangedFor(nameof(IsSeg3Active))]
    [NotifyPropertyChangedFor(nameof(IsSeg3Done))]
    [NotifyPropertyChangedFor(nameof(IsSeg4Active))]
    [NotifyPropertyChangedFor(nameof(IsSeg4Done))]
    public partial OnboardingStep CurrentStep { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsOnboardingUpdateChecking))]
    [NotifyPropertyChangedFor(nameof(IsOnboardingUpdateAvailable))]
    [NotifyPropertyChangedFor(nameof(IsOnboardingUpdateDownloading))]
    [NotifyPropertyChangedFor(nameof(IsOnboardingUpdateError))]
    [NotifyPropertyChangedFor(nameof(ShowSkipButton))]
    [NotifyPropertyChangedFor(nameof(CanStartOnboardingUpdate))]
    [NotifyPropertyChangedFor(nameof(CanCancelOnboardingUpdateDownload))]
    public partial OnboardingUpdateSubState UpdateSubState { get; set; }

    [ObservableProperty]
    public partial string OnboardingUpdateErrorMessage { get; set; }

    public bool IsStepUpdateCheck => CurrentStep == OnboardingStep.UpdateCheck;

    public bool IsOnboardingUpdateChecking => UpdateSubState == OnboardingUpdateSubState.Checking;

    public bool IsOnboardingUpdateAvailable => UpdateSubState == OnboardingUpdateSubState.Available;

    public bool IsOnboardingUpdateDownloading => UpdateSubState == OnboardingUpdateSubState.Downloading;

    public bool IsOnboardingUpdateError => UpdateSubState == OnboardingUpdateSubState.Error;

    public bool IsUpdateInProgress => CurrentStep == OnboardingStep.UpdateCheck
        && (UpdateSubState == OnboardingUpdateSubState.Downloading || _isApplyingOnboardingUpdate);

    public bool IsOnboardingUpdateReady => _updateSnapshot.Phase == UpdatePhase.ReadyToRestart;

    public bool IsOnboardingUpdateVerifyingOrApplying =>
        _updateSnapshot.Phase is UpdatePhase.Verifying or UpdatePhase.Applying || _isApplyingOnboardingUpdate;

    public bool CanStartOnboardingUpdate =>
        UpdateSubState == OnboardingUpdateSubState.Available && !_isApplyingOnboardingUpdate;

    public bool CanCancelOnboardingUpdateDownload =>
        UpdateSubState == OnboardingUpdateSubState.Downloading
        && _updateSnapshot.Phase == UpdatePhase.Downloading
        && !_isApplyingOnboardingUpdate;

    public string OnboardingUpdateCurrentVersionText =>
        string.IsNullOrWhiteSpace(_updateSnapshot.CurrentVersion)
            ? $"v{SettingsViewModel.ResolveCurrentVersionNumber()}"
            : $"v{_updateSnapshot.CurrentVersion}";

    public string OnboardingUpdateTargetVersionText =>
        string.IsNullOrWhiteSpace(_updateSnapshot.TargetVersion)
            ? string.Empty
            : $"v{_updateSnapshot.TargetVersion}";

    public string OnboardingUpdateVersionTransitionText =>
        string.IsNullOrWhiteSpace(_updateSnapshot.TargetVersion)
            ? OnboardingUpdateCurrentVersionText
            : $"{OnboardingUpdateCurrentVersionText} \u2192 {OnboardingUpdateTargetVersionText}";

    public bool HasOnboardingUpdateSize => _updateSnapshot.FileSizeBytes > 0;

    public string OnboardingUpdateSizeText => MainViewModel.FormatUpdateBytes(_updateSnapshot.FileSizeBytes);

    public string OnboardingUpdatePrimaryActionLabel => IsOnboardingUpdateReady
        ? Loc.Instance.UpdateRestartAction
        : Loc.Instance.OnboardingUpdateNowButton;

    public string OnboardingUpdateDownloadingHeading => IsOnboardingUpdateVerifyingOrApplying
        ? Loc.Instance.OnboardingUpdatePreparingTitle
        : Loc.Instance.OnboardingUpdateDownloadingTitle;

    public double OnboardingUpdateProgressPercent => Math.Clamp(_updateSnapshot.ProgressPercent, 0, 100);

    public string OnboardingUpdateProgressPercentText => $"{Math.Clamp(_updateSnapshot.ProgressPercent, 0, 100)}%";

    public bool IsOnboardingUpdatePercentVisible => !IsOnboardingUpdateVerifyingOrApplying;

    public bool IsOnboardingUpdateProgressIndeterminate => IsOnboardingUpdateVerifyingOrApplying;

    public string OnboardingUpdateProgressStatusText
    {
        get
        {
            if (IsOnboardingUpdateVerifyingOrApplying)
            {
                return Loc.GetApp("Update.VerifyingStatus");
            }

            string bytesText = $"{MainViewModel.FormatUpdateBytes(_updateSnapshot.DownloadedBytes)} / {MainViewModel.FormatUpdateBytes(_updateSnapshot.FileSizeBytes)}";
            return Loc.FormatApp("Onboarding.UpdateDownloadingStatusFormat", OnboardingUpdateTargetVersionText, bytesText);
        }
    }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsEnvStateAutoFix))]
    [NotifyPropertyChangedFor(nameof(IsEnvStateEnabling))]
    [NotifyPropertyChangedFor(nameof(IsEnvStateRebootRequired))]
    [NotifyPropertyChangedFor(nameof(IsEnvStateManualGuide))]
    [NotifyPropertyChangedFor(nameof(ShowSkipButton))]
    [NotifyPropertyChangedFor(nameof(EnvManualGuideTitle))]
    [NotifyPropertyChangedFor(nameof(EnvManualGuideSubtitle))]
    [NotifyPropertyChangedFor(nameof(EnvManualStep1Text))]
    [NotifyPropertyChangedFor(nameof(EnvManualStep2Text))]
    [NotifyPropertyChangedFor(nameof(EnvManualStep3Text))]
    public partial EnvSetupSubState EnvSubState { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(CanStartEnvRemediation))]
    public partial bool IsRemediatingEnvironment { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsNotCheckingEnvironment))]
    [NotifyPropertyChangedFor(nameof(CanStartEnvRemediation))]
    public partial bool IsCheckingEnvironment { get; set; }

    public bool IsNotCheckingEnvironment => !IsCheckingEnvironment;

    [ObservableProperty]
    public partial int EnvRemediationPercent { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasEnvRemediationError))]
    public partial string EnvRemediationErrorMessage { get; set; }

    public bool HasEnvRemediationError => !string.IsNullOrWhiteSpace(EnvRemediationErrorMessage);

    public bool IsStepEnvironmentSetup => CurrentStep == OnboardingStep.EnvironmentSetup;

    public bool IsEnvStateAutoFix => EnvSubState == EnvSetupSubState.AutoFix;

    public bool IsEnvStateEnabling => EnvSubState == EnvSetupSubState.Enabling;

    public bool IsEnvStateRebootRequired => EnvSubState == EnvSetupSubState.RebootRequired;

    public bool IsEnvStateManualGuide => EnvSubState is EnvSetupSubState.ManualBios
        or EnvSetupSubState.ManualNested
        or EnvSetupSubState.ManualRepair;

    public bool IsStepSelectIso => CurrentStep == OnboardingStep.SelectIso;

    public bool IsStepPickEdition => CurrentStep == OnboardingStep.PickEdition;

    public bool IsStepBuilding => CurrentStep == OnboardingStep.Building;

    public bool IsStepTemplateGuide => CurrentStep == OnboardingStep.TemplateGuide;

    public bool IsStepBuildingTemplate => CurrentStep == OnboardingStep.BuildingTemplate;

    public bool IsStepReady => CurrentStep == OnboardingStep.Ready;

    public bool ShowSkipButton => CurrentStep switch
    {
        OnboardingStep.UpdateCheck => UpdateSubState == OnboardingUpdateSubState.Checking,
        OnboardingStep.Ready => false,
        OnboardingStep.EnvironmentSetup => EnvSubState is EnvSetupSubState.AutoFix
            or EnvSetupSubState.ManualBios
            or EnvSetupSubState.ManualNested
            or EnvSetupSubState.ManualRepair,
        _ => true,
    };

    public bool IsSeg1Active => ShowEnvironmentStep
        ? CurrentStep == OnboardingStep.EnvironmentSetup
        : CurrentStep is OnboardingStep.SelectIso or OnboardingStep.PickEdition;

    public bool IsSeg1Done => ShowEnvironmentStep
        ? CurrentStep > OnboardingStep.EnvironmentSetup
        : CurrentStep is OnboardingStep.Building or OnboardingStep.TemplateGuide or OnboardingStep.BuildingTemplate or OnboardingStep.Ready;

    public bool IsSeg2Active => ShowEnvironmentStep
        ? CurrentStep is OnboardingStep.SelectIso or OnboardingStep.PickEdition
        : CurrentStep == OnboardingStep.Building;

    public bool IsSeg2Done => ShowEnvironmentStep
        ? CurrentStep is OnboardingStep.Building or OnboardingStep.TemplateGuide or OnboardingStep.BuildingTemplate or OnboardingStep.Ready
        : CurrentStep is OnboardingStep.TemplateGuide or OnboardingStep.BuildingTemplate or OnboardingStep.Ready;

    public bool IsSeg3Active => ShowEnvironmentStep
        ? CurrentStep == OnboardingStep.Building
        : CurrentStep is OnboardingStep.TemplateGuide or OnboardingStep.BuildingTemplate;

    public bool IsSeg3Done => ShowEnvironmentStep
        ? CurrentStep is OnboardingStep.TemplateGuide or OnboardingStep.BuildingTemplate or OnboardingStep.Ready
        : CurrentStep == OnboardingStep.Ready;

    public bool IsSeg4Active => ShowEnvironmentStep
        && CurrentStep is OnboardingStep.TemplateGuide or OnboardingStep.BuildingTemplate;

    public bool IsSeg4Done => ShowEnvironmentStep && CurrentStep == OnboardingStep.Ready;

    // ---------- Step 0: Host Environment Rows & Labels ----------

    public bool CanStartEnvRemediation => !IsRemediatingEnvironment
        && !IsCheckingEnvironment
        && (_hostPrerequisites is null || _hostPrerequisites.CanAutoRemediate);

    public bool IsEnvOsPassed => FindPrereqItem(PrerequisiteCheckId.WindowsVersion) is not { Status: not PrerequisiteStatus.Passed };

    public bool IsEnvOsFailed => !IsEnvOsPassed;

    public string EnvOsValueText => FormatHostOsSummary(_hostPrerequisites);

    public bool IsEnvVirtPassed
    {
        get
        {
            HostPrerequisiteItem? virt = FindPrereqItem(PrerequisiteCheckId.HardwareVirtualization);
            if (virt is null || virt.Status == PrerequisiteStatus.Passed)
            {
                return true;
            }

            // HypervisorNotRunning / VirtualizationDriverNotRunning mean CPU VT-x/AMD-V IS enabled in BIOS;
            // only VMP or hypervisorlaunchtype needs enabling.
            return virt.Reason is PrerequisiteReason.HypervisorNotRunning
                or PrerequisiteReason.VirtualizationDriverNotRunning;
        }
    }

    public bool IsEnvVirtFailed => !IsEnvVirtPassed;

    public string EnvVirtValueText
    {
        get
        {
            if (IsEnvVirtPassed)
            {
                return Loc.Instance.EnvSetupStatusEnabled;
            }

            HostPrerequisiteItem? virt = FindPrereqItem(PrerequisiteCheckId.HardwareVirtualization);
            return virt?.Reason is PrerequisiteReason.SlatNotSupported or PrerequisiteReason.VirtualizationUnsupportedArchitecture
                ? Loc.Instance.EnvSetupStatusUnsupported
                : Loc.Instance.EnvSetupStatusNotEnabled;
        }
    }

    public bool IsEnvVmpPassed
    {
        get
        {
            if (_hostPrerequisites is null)
            {
                return false;
            }

            if (_hostPrerequisites.IsRebootPending)
            {
                return false;
            }

            HostPrerequisiteItem? vmp = FindPrereqItem(PrerequisiteCheckId.VirtualMachinePlatform);
            HostPrerequisiteItem? net = FindPrereqItem(PrerequisiteCheckId.VirtualNetworking);
            HostPrerequisiteItem? virt = FindPrereqItem(PrerequisiteCheckId.HardwareVirtualization);
            return vmp is { Status: PrerequisiteStatus.Passed }
                && net is { Status: PrerequisiteStatus.Passed }
                && virt is { Status: PrerequisiteStatus.Passed };
        }
    }

    public bool IsEnvVmpWarn => !IsEnvVmpPassed;

    public string EnvVmpValueText
    {
        get
        {
            if (IsEnvVmpPassed)
            {
                return Loc.Instance.EnvSetupStatusReady;
            }

            if (_hostPrerequisites?.IsRebootPending == true)
            {
                return Loc.Instance.EnvSetupStatusPendingRestart;
            }

            HostPrerequisiteItem? vmp = FindPrereqItem(PrerequisiteCheckId.VirtualMachinePlatform);
            HostPrerequisiteItem? net = FindPrereqItem(PrerequisiteCheckId.VirtualNetworking);
            bool serviceOnlyDisabled = (vmp?.Reason == PrerequisiteReason.VmComputeDisabled
                    || net?.Reason == PrerequisiteReason.HnsDisabled)
                && vmp?.Reason != PrerequisiteReason.VirtualMachinePlatformMissing
                && net?.Reason != PrerequisiteReason.VirtualNetworkingMissing;

            return serviceOnlyDisabled
                ? Loc.Instance.EnvSetupStatusDisabled
                : Loc.Instance.EnvSetupStatusNotEnabled;
        }
    }

    public string EnvPrimaryActionLabel
    {
        get
        {
            HostRemediationActions actions = _hostPrerequisites?.AggregatedRemediationActions ?? HostRemediationActions.None;
            if (actions != HostRemediationActions.None
                && !actions.HasFlag(HostRemediationActions.EnableVirtualMachinePlatform)
                && !actions.HasFlag(HostRemediationActions.EnableHypervisorAutoLaunch))
            {
                return Loc.Instance.EnvSetupEnableServicesAction;
            }

            return Loc.Instance.EnvSetupEnableVmpAction;
        }
    }

    public string EnvManualGuideTitle => EnvSubState switch
    {
        EnvSetupSubState.ManualNested => Loc.Instance.EnvSetupNestedTitle,
        EnvSetupSubState.ManualRepair => Loc.Instance.EnvSetupRepairTitle,
        _ => Loc.Instance.EnvSetupBiosTitle,
    };

    public string EnvManualGuideSubtitle => EnvSubState switch
    {
        EnvSetupSubState.ManualNested => Loc.Instance.EnvSetupNestedSubtitle,
        EnvSetupSubState.ManualRepair => Loc.Instance.EnvSetupRepairSubtitle,
        _ => Loc.Instance.EnvSetupBiosSubtitle,
    };

    public string EnvManualStep1Text => EnvSubState switch
    {
        EnvSetupSubState.ManualNested => Loc.Instance.EnvSetupNestedStep1,
        EnvSetupSubState.ManualRepair => Loc.Instance.EnvSetupRepairStep1,
        _ => Loc.Instance.EnvSetupBiosStep1,
    };

    public string EnvManualStep2Text => EnvSubState switch
    {
        EnvSetupSubState.ManualNested => Loc.Instance.EnvSetupNestedStep2,
        EnvSetupSubState.ManualRepair => Loc.Instance.EnvSetupRepairStep2,
        _ => Loc.Instance.EnvSetupBiosStep2,
    };

    public string EnvManualStep3Text => EnvSubState switch
    {
        EnvSetupSubState.ManualNested => Loc.Instance.EnvSetupNestedStep3,
        EnvSetupSubState.ManualRepair => Loc.Instance.EnvSetupRepairStep3,
        _ => Loc.Instance.EnvSetupBiosStep3,
    };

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
    [NotifyPropertyChangedFor(nameof(CanCancelTemplateBuild))]
    [NotifyPropertyChangedFor(nameof(ShowTemplateBuildProgress))]
    [NotifyPropertyChangedFor(nameof(TemplateBuildProgressTitle))]
    public partial bool IsCreatingTemplate { get; set; }

    public bool IsNotCreatingTemplate => !IsCreatingTemplate;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(CanCancelTemplateBuild))]
    [NotifyPropertyChangedFor(nameof(TemplateBuildCancelButtonText))]
    public partial bool IsCancelingTemplateBuild { get; set; }

    public bool CanCancelTemplateBuild => IsCreatingTemplate && !IsCancelingTemplateBuild;

    public string TemplateBuildCancelButtonText => IsCancelingTemplateBuild
        ? Loc.Instance.LibraryTemplateBuildCanceling
        : Loc.Instance.CommonCancel;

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
        ? Loc.Instance.OnboardingCreateTemplateButton
        : Loc.Instance.OnboardingCreateDefaultTemplateButton;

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

    public void EnterUpdateCheck(UpdateStateSnapshot initialSnapshot)
    {
        ArgumentNullException.ThrowIfNull(initialSnapshot);

        CancelUpdateCheckCore();
        _updateSnapshot = initialSnapshot;
        OnboardingUpdateErrorMessage = string.Empty;
        _autoApplyWhenReady = false;
        _isApplyingOnboardingUpdate = false;
        IsEnvironmentOnlyMode = false;
        ShowEnvironmentStep = false;
        CurrentStep = OnboardingStep.UpdateCheck;

        if (initialSnapshot.Phase is UpdatePhase.Available or UpdatePhase.ReadyToRestart)
        {
            UpdateSubState = OnboardingUpdateSubState.Available;
            NotifyOnboardingUpdatePropertiesChanged();
            return;
        }

        if (initialSnapshot.Phase is UpdatePhase.Downloading or UpdatePhase.Verifying or UpdatePhase.Applying)
        {
            UpdateSubState = OnboardingUpdateSubState.Downloading;
            NotifyOnboardingUpdatePropertiesChanged();
            return;
        }

        UpdateSubState = OnboardingUpdateSubState.Checking;
        NotifyOnboardingUpdatePropertiesChanged();
        _ = RunInitialUpdateCheckAsync();
    }

    public void ApplyUpdateSnapshot(UpdateStateSnapshot snapshot)
    {
        ArgumentNullException.ThrowIfNull(snapshot);

        if (!string.IsNullOrWhiteSpace(snapshot.JustUpdatedFromVersion))
        {
            _wasJustUpdatedThisSession = true;
        }

        _updateSnapshot = snapshot;
        NotifyOnboardingUpdatePropertiesChanged();

        if (CurrentStep != OnboardingStep.UpdateCheck || _isRunningInitialUpdateCheck)
        {
            return;
        }

        if (UpdateSubState == OnboardingUpdateSubState.Downloading)
        {
            switch (snapshot.Phase)
            {
                case UpdatePhase.ReadyToRestart:
                    if (_autoApplyWhenReady && !_isApplyingOnboardingUpdate)
                    {
                        _ = ApplyOnboardingUpdateCoreAsync();
                    }
                    else if (!_isApplyingOnboardingUpdate)
                    {
                        UpdateSubState = OnboardingUpdateSubState.Available;
                    }

                    break;

                case UpdatePhase.Error:
                    _autoApplyWhenReady = false;
                    _isApplyingOnboardingUpdate = false;
                    OnboardingUpdateErrorMessage = string.IsNullOrWhiteSpace(snapshot.ErrorMessage)
                        ? Loc.GetApp("Update.ErrorGeneric")
                        : snapshot.ErrorMessage;
                    UpdateSubState = OnboardingUpdateSubState.Error;
                    break;

                case UpdatePhase.Available when !_isApplyingOnboardingUpdate && !_isAwaitingOnboardingDownload:
                    _autoApplyWhenReady = false;
                    UpdateSubState = OnboardingUpdateSubState.Available;
                    break;

                case UpdatePhase.UpToDate or UpdatePhase.DisabledUnsupported when !_isApplyingOnboardingUpdate:
                    _autoApplyWhenReady = false;
                    CompleteUpdateCheckAndAdvance();
                    break;
            }

            return;
        }

        if (UpdateSubState == OnboardingUpdateSubState.Available)
        {
            if (snapshot.Phase is UpdatePhase.Downloading or UpdatePhase.Verifying or UpdatePhase.Applying)
            {
                UpdateSubState = OnboardingUpdateSubState.Downloading;
            }
            else if (snapshot.Phase is UpdatePhase.UpToDate or UpdatePhase.DisabledUnsupported)
            {
                CompleteUpdateCheckAndAdvance();
            }

            return;
        }

        if (UpdateSubState == OnboardingUpdateSubState.Error
            && snapshot.Phase is UpdatePhase.Downloading or UpdatePhase.Verifying)
        {
            OnboardingUpdateErrorMessage = string.Empty;
            UpdateSubState = OnboardingUpdateSubState.Downloading;
        }
    }

    public void EnterStandardOnboarding()
    {
        CancelUpdateCheckCore();
        IsEnvironmentOnlyMode = false;
        ShowEnvironmentStep = false;
        if (CurrentStep is OnboardingStep.UpdateCheck or OnboardingStep.EnvironmentSetup)
        {
            CurrentStep = !string.IsNullOrWhiteSpace(_builtBaseImageId)
                ? OnboardingStep.TemplateGuide
                : OnboardingStep.SelectIso;
        }
    }

    public void EnterEnvironmentSetup(
        bool isEnvironmentOnlyMode,
        HostPrerequisiteReport? report,
        HostRemediationProgress? remediationProgress,
        bool isRemediationInProgress)
    {
        CancelUpdateCheckCore();
        IsEnvironmentOnlyMode = isEnvironmentOnlyMode;
        ShowEnvironmentStep = !isEnvironmentOnlyMode;
        CurrentStep = OnboardingStep.EnvironmentSetup;
        if (IsRemediatingEnvironment
            || remediationProgress is { IsRunning: true }
            || (isRemediationInProgress && remediationProgress is null))
        {
            EnvSubState = EnvSetupSubState.Enabling;
        }

        SyncHostEnvironment(report, remediationProgress, isRemediationInProgress);
    }

    public void SyncHostEnvironment(
        HostPrerequisiteReport? report,
        HostRemediationProgress? remediationProgress,
        bool isRemediationInProgress)
    {
        if (report is not null)
        {
            _hostPrerequisites = report;
            NotifyHostEnvironmentRowsChanged();
        }

        // Never let periodic 4s GetStatus snapshots clobber an active UAC prompt, active 500ms poller,
        // or an in-flight completion transition (toast + Environment-Only dismiss).
        if (_isStartingEnvRemediation || _isFinishingEnvRemediation || _envRemediationPollCts is not null)
        {
            return;
        }

        bool isActivelyEnabling = remediationProgress is { IsRunning: true }
            || (isRemediationInProgress && remediationProgress is null);
        if (isActivelyEnabling)
        {
            if (CurrentStep == OnboardingStep.EnvironmentSetup)
            {
                EnvSubState = EnvSetupSubState.Enabling;
            }

            IsRemediatingEnvironment = true;
            if (remediationProgress is not null)
            {
                _activeEnvRemediationOpId = remediationProgress.OperationId;
                if (string.Equals(_handledEnvRemediationOpId, remediationProgress.OperationId, StringComparison.Ordinal))
                {
                    _handledEnvRemediationOpId = null;
                }

                ApplyEnvRemediationProgress(remediationProgress);
            }

            if (_envRemediationPollCts is null && CurrentStep == OnboardingStep.EnvironmentSetup)
            {
                _ = PollHostRemediationProgressAsync(_activeEnvRemediationOpId);
            }

            return;
        }

        // Detached DISM drain after timeout: service keeps IsHostRemediationInProgress == true to block
        // retries/restarts until the timed-out child exits, while latest progress is already completed-failed.
        // Stay on the failure/reboot view displaying ErrorMessage without oscillating back into Enabling.
        if (isRemediationInProgress
            && remediationProgress is { IsCompleted: true, Succeeded: false } failedDuringDrain)
        {
            _activeEnvRemediationOpId = null;
            IsRemediatingEnvironment = false;
            if (CurrentStep == OnboardingStep.EnvironmentSetup)
            {
                if (!string.IsNullOrWhiteSpace(failedDuringDrain.ErrorMessage))
                {
                    EnvRemediationErrorMessage = failedDuringDrain.ErrorMessage;
                }

                EnvSubState = failedDuringDrain.RequiresReboot
                    ? EnvSetupSubState.RebootRequired
                    : (_hostPrerequisites is not null
                        ? ResolveEnvSubStateForReport(_hostPrerequisites)
                        : EnvSetupSubState.AutoFix);
            }

            return;
        }

        if (remediationProgress is { IsCompleted: true } completed
            && IsRemediatingEnvironment
            && _envRemediationPollCts is null
            && (string.IsNullOrWhiteSpace(_activeEnvRemediationOpId)
                || string.Equals(_activeEnvRemediationOpId, completed.OperationId, StringComparison.Ordinal))
            && (string.IsNullOrWhiteSpace(completed.OperationId)
                || !string.Equals(_handledEnvRemediationOpId, completed.OperationId, StringComparison.Ordinal)))
        {
            _ = HandleHostRemediationFinishedAsync(completed);
            return;
        }

        if (CurrentStep != OnboardingStep.EnvironmentSetup || report is null)
        {
            return;
        }

        _activeEnvRemediationOpId = null;
        IsRemediatingEnvironment = false;
        if (report.IsRuntimeReady)
        {
            if (IsEnvironmentOnlyMode)
            {
                _dismissEnvironmentStepForSession?.Invoke();
            }
            else
            {
                CurrentStep = !string.IsNullOrWhiteSpace(_builtBaseImageId)
                    ? OnboardingStep.TemplateGuide
                    : OnboardingStep.SelectIso;
            }

            return;
        }

        EnvSubState = ResolveEnvSubStateForReport(report);
    }

    public void ApplyEnvRemediationProgress(HostRemediationProgress progress)
    {
        EnvRemediationPercent = Math.Clamp(progress.PercentComplete, 0, 100);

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
            if (i < EnvRemediationSteps.Count)
            {
                EnvRemediationSteps[i].Update(key, args, fallback, isCompleted);
            }
            else
            {
                EnvRemediationSteps.Add(new OnboardingBuildStepItem(key, args, fallback, isCompleted));
            }
        }

        while (EnvRemediationSteps.Count > desired.Count)
        {
            EnvRemediationSteps.RemoveAt(EnvRemediationSteps.Count - 1);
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
        _hasCompatibleSealedTemplate = GuestEnvironmentCompatibility.HasAnyCompatibleSealedTemplate(state);
        _existingBaseImageNames.Clear();
        for (int i = 0; i < state.BaseImages.Count; i++)
        {
            _existingBaseImageNames.Add(state.BaseImages[i].Name);
        }

        _existingTemplateNames.Clear();
        for (int i = 0; i < state.Templates.Count; i++)
        {
            _existingTemplateNames.Add(state.Templates[i].Name);
        }

        OnPropertyChanged(nameof(DefaultCustomTemplateNamePlaceholder));
        OnPropertyChanged(nameof(DefaultImageNamePlaceholder));
        OnPropertyChanged(nameof(EffectiveImageName));

        BaseImageRecord? latestCompatibleBase = null;
        for (int i = state.BaseImages.Count - 1; i >= 0; i--)
        {
            if (!GuestEnvironmentCompatibility.IsBaseImageOutdated(state.BaseImages[i]))
            {
                latestCompatibleBase = state.BaseImages[i];
                break;
            }
        }

        if (latestCompatibleBase is not null)
        {
            _builtBaseImageId = latestCompatibleBase.Id;
            _builtBaseImageName = latestCompatibleBase.Name;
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
                    _ = HandleBuildFinishedAsync(buildProgress, latestCompatibleBase);
                }
            }
        }
        else if (latestCompatibleBase is not null
            && CurrentStep is OnboardingStep.SelectIso or OnboardingStep.PickEdition
            && (buildProgress is null || (buildProgress.IsCompleted && string.IsNullOrWhiteSpace(buildProgress.ErrorMessage))))
        {
            CurrentStep = templateBuildProgress is { IsCompleted: false }
                ? OnboardingStep.BuildingTemplate
                : OnboardingStep.TemplateGuide;
        }

        if (CurrentStep is OnboardingStep.TemplateGuide or OnboardingStep.BuildingTemplate
            && templateBuildProgress is not null)
        {
            if (!templateBuildProgress.IsCompleted)
            {
                if (!IsCreatingTemplate)
                {
                    CurrentStep = OnboardingStep.BuildingTemplate;
                    IsCreatingTemplate = true;
                    IsCancelingTemplateBuild = false;
                    _activeTemplateBuildOperationId = templateBuildProgress.OperationId;
                    if (string.Equals(_handledTemplateBuildOperationId, templateBuildProgress.OperationId, StringComparison.Ordinal))
                    {
                        _handledTemplateBuildOperationId = null;
                    }

                    string targetName = !string.IsNullOrWhiteSpace(templateBuildProgress.TargetName)
                        ? templateBuildProgress.TargetName
                        : ResolveDefaultTemplateName(_existingTemplateNames, SummaryBaseImageName);
                    TemplateBuildTargetName = targetName;
                    ApplyTemplateBuildProgress(templateBuildProgress);
                    _ = ResumeTemplateBuildPollAsync(templateBuildProgress.OperationId, targetName);
                }
                else if (string.IsNullOrWhiteSpace(_activeTemplateBuildOperationId)
                    || string.Equals(_activeTemplateBuildOperationId, templateBuildProgress.OperationId, StringComparison.Ordinal))
                {
                    CurrentStep = OnboardingStep.BuildingTemplate;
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

        for (int i = 0; i < EnvRemediationSteps.Count; i++)
        {
            EnvRemediationSteps[i].RefreshLocalizedText();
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

        NotifyHostEnvironmentRowsChanged();
        NotifyOnboardingUpdatePropertiesChanged();
        OnPropertyChanged(nameof(EnvManualGuideTitle));
        OnPropertyChanged(nameof(EnvManualGuideSubtitle));
        OnPropertyChanged(nameof(EnvManualStep1Text));
        OnPropertyChanged(nameof(EnvManualStep2Text));
        OnPropertyChanged(nameof(EnvManualStep3Text));
        OnPropertyChanged(nameof(TemplateBuildProgressTitle));
        OnPropertyChanged(nameof(TemplateBuildCancelButtonText));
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
        _pollingGeneration++;
        CancelUpdateCheckCore();

        _envRemediationPollCts?.Cancel();
        _envRemediationPollCts?.Dispose();
        _envRemediationPollCts = null;
        IsRemediatingEnvironment = false;

        _buildPollCts?.Cancel();
        _buildPollCts?.Dispose();
        _buildPollCts = null;
        IsBuilding = false;

        _templateBuildPollCts?.Cancel();
        _templateBuildPollCts?.Dispose();
        _templateBuildPollCts = null;
        ClearTemplateBuildProgress();
        IsCancelingTemplateBuild = false;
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
    private void OpenMicrosoftIsoDownload()
    {
        if (OpenExternalUrlOverride is { } opener)
        {
            opener(MicrosoftWindows11DownloadUrl);
            return;
        }

        try
        {
            using Process? _ = Process.Start(new ProcessStartInfo(MicrosoftWindows11DownloadUrl)
            {
                UseShellExecute = true,
            });
        }
        catch (Win32Exception ex)
        {
            AppDiagnostics.Warning("Onboarding", $"Failed to open Microsoft Windows 11 download URL: {ex.Message}");
        }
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

        int generation = _pollingGeneration;
        var request = new BuildBaseImageRequest(
            IsoPath: isoPath,
            ImageIndex: SelectedEdition.ImageIndex,
            Name: name);

        AppDiagnostics.Debug("Onboarding", $"Starting onboarding base image build '{name}' from '{isoPath}' index={SelectedEdition.ImageIndex}.");
        IpcResponse response = await _backend.SendAsync(
            new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommands.BuildBaseImage, BuildBaseImage: request));

        if (_disposed || generation != _pollingGeneration)
        {
            return;
        }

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
                await HandleBuildFinishedAsync(initialProgress, response.BaseImage);
                return;
            }

            await PollBuildProgressAsync(initialProgress.OperationId);
            return;
        }

        IsBuilding = false;
        BuildProgressPercent = 100;
        if (response.BaseImage is not null)
        {
            _builtBaseImageId = response.BaseImage.Id;
            _builtBaseImageName = response.BaseImage.Name;
            OnPropertyChanged(nameof(SummaryBaseImageName));
        }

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
        if (IsCreatingTemplate)
        {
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

        string templateName = IsCleanTemplateChoice
            ? ResolveDefaultTemplateName(_existingTemplateNames, SummaryBaseImageName)
            : (string.IsNullOrWhiteSpace(CustomTemplateName)
                ? Loc.FormatApp("Library.DefaultTemplateNameFormat", _knownTemplateCount + 1)
                : CustomTemplateName.Trim());
        string templateDescription = IsCleanTemplateChoice
            ? string.Empty
            : CustomTemplateDescription.Trim();

        int generation = _pollingGeneration;
        IsCreatingTemplate = true;
        IsCancelingTemplateBuild = false;
        _activeTemplateBuildOperationId = null;
        ClearTemplateBuildProgress();
        TemplateBuildTargetName = templateName;
        CurrentStep = OnboardingStep.BuildingTemplate;

        try
        {
            var createReq = new CreateTemplateRequest(
                Name: templateName,
                Description: templateDescription,
                BaseImageId: _builtBaseImageId);

            IpcResponse response = await _backend.SendAsync(
                new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommands.CreateTemplate, CreateTemplate: createReq));

            if (_disposed || generation != _pollingGeneration)
            {
                return;
            }

            if (!response.Success)
            {
                CurrentStep = OnboardingStep.TemplateGuide;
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
            if (generation == _pollingGeneration)
            {
                ClearTemplateBuildProgress();
                IsCancelingTemplateBuild = false;
                IsCreatingTemplate = false;
            }
        }
    }

    [RelayCommand]
    private async Task CancelTemplateBuildAsync()
    {
        if (!CanCancelTemplateBuild)
        {
            return;
        }

        int generation = _pollingGeneration;
        IsCancelingTemplateBuild = true;
        try
        {
            string? operationId = _activeTemplateBuildOperationId ?? _lastTemplateBuildProgress?.OperationId;
            IpcResponse response = await _backend.SendAsync(
                new IpcRequest(
                    Guid.NewGuid().ToString("N"),
                    IpcCommands.CancelTemplateBuild,
                    Name: operationId));

            if (_disposed || generation != _pollingGeneration)
            {
                return;
            }

            if (!response.Success)
            {
                IsCancelingTemplateBuild = false;
                if (IsElevationRequired(response))
                {
                    AppDiagnostics.Info("Onboarding", $"CancelTemplateBuild elevation prompt was cancelled for op='{operationId}'.");
                    _showToast(Loc.Instance.LibraryTabTemplates, Loc.Instance.CommonElevationCancelled);
                    return;
                }

                AppDiagnostics.Warning("Onboarding", $"CancelTemplateBuild failed for op='{operationId}': {response.ErrorMessage}");
                _showErrorDialog(response.ErrorMessage ?? Loc.Instance.CommonError);
                return;
            }

            if (response.TemplateBuildProgress is BuildProgressInfo progress)
            {
                if (progress.IsCompleted)
                {
                    _templateBuildPollCts?.Cancel();
                    string fallbackName = !string.IsNullOrWhiteSpace(progress.TargetName)
                        ? progress.TargetName
                        : TemplateBuildTargetName;
                    bool completedCleanly = IsCleanTemplateReady(progress);
                    await HandleTemplateBuildFinishedAsync(
                        progress,
                        fallbackName,
                        response.Template,
                        wasUserCanceled: !completedCleanly);
                }
                else
                {
                    ApplyTemplateBuildProgress(progress);
                }
            }
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            AppDiagnostics.Warning("Onboarding", $"CancelTemplateBuild error: {ex.Message}", ex);
            if (generation == _pollingGeneration)
            {
                IsCancelingTemplateBuild = false;
                _showErrorDialog(ex.Message);
            }
        }
    }

    [RelayCommand]
    private async Task EnableEnvironmentAsync()
    {
        if (!CanStartEnvRemediation || _isStartingEnvRemediation)
        {
            return;
        }

        EnvRemediationErrorMessage = string.Empty;
        EnvRemediationSteps.Clear();
        EnvRemediationPercent = 5;
        IsRemediatingEnvironment = true;

        int generation = _pollingGeneration;
        HostRemediationActions? actions = _hostPrerequisites is { AggregatedRemediationActions: not HostRemediationActions.None }
            ? _hostPrerequisites.AggregatedRemediationActions
            : null;

        IpcResponse response;
        bool ipcCompleted = false;
        _isStartingEnvRemediation = true;
        try
        {
            response = await _backend.SendAsync(
                new IpcRequest(
                    Guid.NewGuid().ToString("N"),
                    IpcCommands.RemediateHostPrerequisites,
                    RemediationActions: actions));
            ipcCompleted = true;
        }
        finally
        {
            _isStartingEnvRemediation = false;
            if (!ipcCompleted)
            {
                IsRemediatingEnvironment = false;
            }
        }

        if (_disposed || generation != _pollingGeneration)
        {
            return;
        }

        if (!response.Success)
        {
            IsRemediatingEnvironment = false;
            if (IsElevationRequired(response))
            {
                AppDiagnostics.Info("Onboarding", "RemediateHostPrerequisites elevation prompt was cancelled.");
                _showToast(Loc.Instance.EnvSetupTitle, Loc.Instance.CommonElevationCancelled);
                return;
            }

            if (response.HostRemediationProgress is { IsRunning: true } runningProgress)
            {
                IsRemediatingEnvironment = true;
                EnvSubState = EnvSetupSubState.Enabling;
                _activeEnvRemediationOpId = runningProgress.OperationId;
                ApplyEnvRemediationProgress(runningProgress);
                await PollHostRemediationProgressAsync(runningProgress.OperationId);
                return;
            }

            EnvRemediationErrorMessage = response.ErrorMessage ?? Loc.Instance.CommonError;
            return;
        }

        IsRemediatingEnvironment = true;
        EnvSubState = EnvSetupSubState.Enabling;
        if (response.HostRemediationProgress is HostRemediationProgress initialProgress)
        {
            _activeEnvRemediationOpId = initialProgress.OperationId;
            if (string.Equals(_handledEnvRemediationOpId, initialProgress.OperationId, StringComparison.Ordinal))
            {
                _handledEnvRemediationOpId = null;
            }

            ApplyEnvRemediationProgress(initialProgress);
            if (initialProgress.IsCompleted)
            {
                await HandleHostRemediationFinishedAsync(initialProgress);
                return;
            }

            await PollHostRemediationProgressAsync(initialProgress.OperationId);
            return;
        }

        await PollHostRemediationProgressAsync(operationId: null);
    }

    [RelayCommand]
    private async Task RecheckEnvironmentAsync()
    {
        if (IsCheckingEnvironment || IsRemediatingEnvironment)
        {
            return;
        }

        EnvRemediationErrorMessage = string.Empty;
        IsCheckingEnvironment = true;
        try
        {
            IpcResponse response = await _backend.SendAsync(
                new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommands.GetHostPrerequisites));

            if (!response.Success)
            {
                _showErrorDialog(response.ErrorMessage ?? Loc.Instance.CommonError);
                return;
            }

            if (response.HostPrerequisites is HostPrerequisiteReport refreshed)
            {
                _hostPrerequisites = refreshed;
                NotifyHostEnvironmentRowsChanged();

                if (refreshed.IsRuntimeReady)
                {
                    await CompleteEnvironmentSetupReadyAsync();
                    return;
                }

                EnvSubState = ResolveEnvSubStateForReport(refreshed);
            }
        }
        finally
        {
            IsCheckingEnvironment = false;
        }
    }

    [RelayCommand]
    private void DeferRestart()
    {
        // Deferring restart dismisses Step 0 for this session only — NEVER marks OnboardingCompleted = true.
        _dismissEnvironmentStepForSession?.Invoke();
    }

    [RelayCommand]
    private void RequestRestart()
    {
        if (_showDialog is not null && _closeDialog is not null)
        {
            _showDialog(new ModalDialogViewModel(
                kind: ModalDialogKind.Confirm,
                title: Loc.Instance.EnvSetupRestartConfirmTitle,
                message: Loc.Instance.EnvSetupRestartConfirmMessage,
                primaryLabel: Loc.Instance.EnvSetupRestartNow,
                close: _closeDialog,
                isPrimaryDanger: false,
                cancelLabel: Loc.Instance.CommonCancel,
                onPrimaryAsync: ExecuteSystemRestartAsync));
            return;
        }

        _ = ExecuteSystemRestartAsync();
    }

    private async Task ExecuteSystemRestartAsync()
    {
        IpcResponse response = await _backend.SendAsync(
            new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommands.RequestSystemRestart));

        if (!response.Success)
        {
            if (IsElevationRequired(response))
            {
                _showToast(Loc.Instance.EnvSetupRebootTitle, Loc.Instance.CommonElevationCancelled);
                return;
            }

            _showErrorDialog(response.ErrorMessage ?? Loc.Instance.CommonError);
            return;
        }

        _showToast(Loc.Instance.EnvSetupRestartInitiatedToastTitle, Loc.Instance.EnvSetupRestartInitiatedToastBody);
    }

    [RelayCommand]
    private async Task FinishOnboardingAsync()
    {
        await _onExitOnboardingAsync(false, NavigationSection.Home);
    }

    [RelayCommand]
    private void SkipOnboardingUpdateCheck()
    {
        CancelUpdateCheckCore();
        CompleteUpdateCheckAndAdvance();
    }

    [RelayCommand]
    private async Task StartOnboardingUpdateAsync()
    {
        if (CurrentStep != OnboardingStep.UpdateCheck || _isApplyingOnboardingUpdate || IsOnboardingUpdateDownloading)
        {
            return;
        }

        if (_updateSnapshot.Phase == UpdatePhase.ReadyToRestart)
        {
            await ApplyOnboardingUpdateCoreAsync();
            return;
        }

        if (_downloadUpdateAsync is null)
        {
            return;
        }

        int checkGen = ++_updateCheckGeneration;
        int pollGen = _pollingGeneration;
        OnboardingUpdateErrorMessage = string.Empty;
        _autoApplyWhenReady = true;
        _isAwaitingOnboardingDownload = true;
        UpdateSubState = OnboardingUpdateSubState.Downloading;
        NotifyOnboardingUpdatePropertiesChanged();

        try
        {
            UpdateStateSnapshot result = await _downloadUpdateAsync();
            if (_disposed || checkGen != _updateCheckGeneration || pollGen != _pollingGeneration || CurrentStep != OnboardingStep.UpdateCheck)
            {
                return;
            }

            _updateSnapshot = result;
            NotifyOnboardingUpdatePropertiesChanged();

            if (result.Phase == UpdatePhase.ReadyToRestart)
            {
                if (_autoApplyWhenReady && !_isApplyingOnboardingUpdate)
                {
                    await ApplyOnboardingUpdateCoreAsync();
                }

                return;
            }

            if (result.Phase == UpdatePhase.Error)
            {
                _autoApplyWhenReady = false;
                OnboardingUpdateErrorMessage = string.IsNullOrWhiteSpace(result.ErrorMessage)
                    ? Loc.GetApp("Update.ErrorGeneric")
                    : result.ErrorMessage;
                UpdateSubState = OnboardingUpdateSubState.Error;
                return;
            }

            if (result.Phase == UpdatePhase.Available && result.PausedForServiceOffline)
            {
                _autoApplyWhenReady = false;
                OnboardingUpdateErrorMessage = Loc.GetApp("Update.PausedServiceOfflineTip");
                UpdateSubState = OnboardingUpdateSubState.Error;
                return;
            }

            if (result.Phase == UpdatePhase.Available)
            {
                _autoApplyWhenReady = false;
                UpdateSubState = OnboardingUpdateSubState.Available;
                return;
            }

            if (result.Phase is UpdatePhase.UpToDate or UpdatePhase.DisabledUnsupported)
            {
                _autoApplyWhenReady = false;
                CompleteUpdateCheckAndAdvance();
                return;
            }

            // Fallback (e.g. tray bridge disconnected mid-download and returned a stale Downloading snapshot).
            _autoApplyWhenReady = false;
            OnboardingUpdateErrorMessage = string.IsNullOrWhiteSpace(result.ErrorMessage)
                ? Loc.GetApp("Update.ErrorGeneric")
                : result.ErrorMessage;
            UpdateSubState = OnboardingUpdateSubState.Error;
        }
        catch (OperationCanceledException)
        {
            _autoApplyWhenReady = false;
            if (!_disposed && checkGen == _updateCheckGeneration && pollGen == _pollingGeneration && CurrentStep == OnboardingStep.UpdateCheck)
            {
                UpdateSubState = OnboardingUpdateSubState.Available;
            }
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            _autoApplyWhenReady = false;
            AppDiagnostics.Warning("Onboarding", "Onboarding update download failed.", ex);
            if (!_disposed && checkGen == _updateCheckGeneration && pollGen == _pollingGeneration && CurrentStep == OnboardingStep.UpdateCheck)
            {
                OnboardingUpdateErrorMessage = string.IsNullOrWhiteSpace(ex.Message)
                    ? Loc.GetApp("Update.ErrorGeneric")
                    : ex.Message;
                UpdateSubState = OnboardingUpdateSubState.Error;
            }
        }
        finally
        {
            if (checkGen == _updateCheckGeneration)
            {
                _isAwaitingOnboardingDownload = false;
            }
        }
    }

    [RelayCommand]
    private async Task CancelOnboardingUpdateDownloadAsync()
    {
        if (!CanCancelOnboardingUpdateDownload)
        {
            return;
        }

        _autoApplyWhenReady = false;
        if (_cancelUpdateDownloadAsync is not null)
        {
            try
            {
                await _cancelUpdateDownloadAsync();
            }
            catch (Exception ex) when (ex is not OutOfMemoryException)
            {
                AppDiagnostics.Warning("Onboarding", "Canceling onboarding update download failed.", ex);
            }
        }

        if (!_disposed
            && CurrentStep == OnboardingStep.UpdateCheck
            && UpdateSubState == OnboardingUpdateSubState.Downloading
            && _updateSnapshot.Phase is not UpdatePhase.Verifying and not UpdatePhase.Applying)
        {
            UpdateSubState = OnboardingUpdateSubState.Available;
        }
    }

    [RelayCommand]
    private async Task RetryOnboardingUpdateAsync()
    {
        if (CurrentStep != OnboardingStep.UpdateCheck || _isApplyingOnboardingUpdate)
        {
            return;
        }

        OnboardingUpdateErrorMessage = string.Empty;

        if (_updateSnapshot.Phase == UpdatePhase.ReadyToRestart)
        {
            await ApplyOnboardingUpdateCoreAsync();
            return;
        }

        if (_updateSnapshot.Phase == UpdatePhase.Available && !string.IsNullOrWhiteSpace(_updateSnapshot.TargetVersion))
        {
            await StartOnboardingUpdateAsync();
            return;
        }

        if (_checkForOnboardingUpdateAsync is null)
        {
            CompleteUpdateCheckAndAdvance();
            return;
        }

        int checkGen = ++_updateCheckGeneration;
        int pollGen = _pollingGeneration;
        var cts = new CancellationTokenSource(UpdateRetryCheckTimeout);
        _updateCheckCts?.Cancel();
        _updateCheckCts?.Dispose();
        _updateCheckCts = cts;
        _isRunningInitialUpdateCheck = true;
        UpdateSubState = OnboardingUpdateSubState.Checking;
        NotifyOnboardingUpdatePropertiesChanged();

        try
        {
            UpdateStateSnapshot checkedSnap = await _checkForOnboardingUpdateAsync(true, cts.Token);
            if (_disposed || checkGen != _updateCheckGeneration || pollGen != _pollingGeneration || CurrentStep != OnboardingStep.UpdateCheck)
            {
                return;
            }

            // Ensure local coordinator timeouts (which restore snapshot without throwing) consistently surface Error.
            cts.Token.ThrowIfCancellationRequested();

            _updateSnapshot = checkedSnap;
            _isRunningInitialUpdateCheck = false;
            NotifyOnboardingUpdatePropertiesChanged();

            if (checkedSnap.Phase == UpdatePhase.ReadyToRestart)
            {
                await ApplyOnboardingUpdateCoreAsync();
                return;
            }

            if (checkedSnap.Phase == UpdatePhase.Available)
            {
                UpdateSubState = OnboardingUpdateSubState.Available;
                await StartOnboardingUpdateAsync();
                return;
            }

            if (checkedSnap.Phase is UpdatePhase.Downloading or UpdatePhase.Verifying or UpdatePhase.Applying)
            {
                _autoApplyWhenReady = true;
                UpdateSubState = OnboardingUpdateSubState.Downloading;
                return;
            }

            if (checkedSnap.Phase is UpdatePhase.UpToDate or UpdatePhase.ChannelAheadOfStable or UpdatePhase.DisabledUnsupported)
            {
                CompleteUpdateCheckAndAdvance();
                return;
            }

            OnboardingUpdateErrorMessage = string.IsNullOrWhiteSpace(checkedSnap.ErrorMessage)
                ? Loc.GetApp("Update.ErrorGeneric")
                : checkedSnap.ErrorMessage;
            UpdateSubState = OnboardingUpdateSubState.Error;
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            if (!_disposed && checkGen == _updateCheckGeneration && pollGen == _pollingGeneration && CurrentStep == OnboardingStep.UpdateCheck)
            {
                OnboardingUpdateErrorMessage = ex is OperationCanceledException
                    ? Loc.GetApp("Update.ErrorGeneric")
                    : (string.IsNullOrWhiteSpace(ex.Message) ? Loc.GetApp("Update.ErrorGeneric") : ex.Message);
                UpdateSubState = OnboardingUpdateSubState.Error;
            }
        }
        finally
        {
            if (checkGen == _updateCheckGeneration)
            {
                _isRunningInitialUpdateCheck = false;
            }

            if (ReferenceEquals(_updateCheckCts, cts))
            {
                _updateCheckCts = null;
            }

            cts.Dispose();
        }
    }

    [RelayCommand]
    private async Task SkipOnboardingAsync()
    {
        if (CurrentStep == OnboardingStep.UpdateCheck)
        {
            SkipOnboardingUpdateCheck();
            return;
        }

        if (CurrentStep == OnboardingStep.EnvironmentSetup)
        {
            // Skipping Step 0 dismisses for this session only so onboarding automatically resumes after reboot.
            _dismissEnvironmentStepForSession?.Invoke();
            return;
        }

        NavigationSection targetSection = ResolveSkipTargetSection();
        await _onExitOnboardingAsync(true, targetSection);
    }

    internal NavigationSection ResolveSkipTargetSection()
    {
        if (IsStepBuilding || IsBuilding)
        {
            return NavigationSection.BaseImages;
        }

        if (IsStepBuildingTemplate || IsCreatingTemplate)
        {
            return NavigationSection.Templates;
        }

        return NavigationSection.Home;
    }

    internal static string ResolveDefaultTemplateName(
        IReadOnlyList<string> existingTemplateNames,
        string baseImageName)
    {
        string defaultName = SandvisorLocalizer.Get("Home.EnvCleanSystem");
        if (string.IsNullOrWhiteSpace(defaultName))
        {
            defaultName = "Default Template";
        }

        for (int i = 0; i < existingTemplateNames.Count; i++)
        {
            if (string.Equals(existingTemplateNames[i], defaultName, StringComparison.OrdinalIgnoreCase))
            {
                return string.IsNullOrWhiteSpace(baseImageName)
                    ? $"{defaultName} (2)"
                    : $"{defaultName} ({baseImageName})";
            }
        }

        return defaultName;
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
                        await HandleBuildFinishedAsync(progress, pollResponse.BaseImage);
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

    private async Task HandleBuildFinishedAsync(BuildProgressInfo progress, BaseImageRecord? builtBaseImage = null)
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

        if (builtBaseImage is not null)
        {
            _builtBaseImageId = builtBaseImage.Id;
            _builtBaseImageName = builtBaseImage.Name;
        }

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
        int generation = _pollingGeneration;
        try
        {
            await PollTemplateBuildProgressAsync(operationId, fallbackTargetName);
        }
        finally
        {
            if (generation == _pollingGeneration)
            {
                ClearTemplateBuildProgress();
                IsCancelingTemplateBuild = false;
                IsCreatingTemplate = false;
            }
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
                    CurrentStep = OnboardingStep.TemplateGuide;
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
                    CurrentStep = _hasCompatibleSealedTemplate
                        ? OnboardingStep.Ready
                        : OnboardingStep.TemplateGuide;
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
        SoftwareTemplateRecord? createdTemplate,
        bool wasUserCanceled = false)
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

        bool completedCleanly = IsCleanTemplateReady(progress);
        bool isCanceled = !completedCleanly
            && (wasUserCanceled
                || IsCancelingTemplateBuild
                || string.Equals(progress.StageKey, "BuildStep.TemplateCanceled", StringComparison.OrdinalIgnoreCase)
                || string.Equals(progress.StageKey, "BuildStep.Canceled", StringComparison.OrdinalIgnoreCase));

        if (isCanceled)
        {
            AppDiagnostics.Info("Onboarding", $"Onboarding template build op='{progress.OperationId}' canceled.");
            ClearTemplateBuildProgress();
            IsCancelingTemplateBuild = false;
            IsCreatingTemplate = false;
            CurrentStep = OnboardingStep.TemplateGuide;
            _showToast(Loc.Instance.LibraryTabTemplates, Loc.Instance.LibraryTemplateBuildCanceledToast);
            await _refreshStateAsync();
            return;
        }

        bool isFailedStage = string.Equals(progress.StageKey, "BuildStep.TemplateFailed", StringComparison.OrdinalIgnoreCase)
            || string.Equals(progress.StageKey, "BuildStep.Failed", StringComparison.OrdinalIgnoreCase);

        if (!string.IsNullOrWhiteSpace(progress.ErrorMessage) || isFailedStage)
        {
            string errorText = !string.IsNullOrWhiteSpace(progress.ErrorMessage)
                ? progress.ErrorMessage
                : SandvisorLocalizer.FormatOrFallback(progress.StageKey, progress.StageArgs, progress.Stage);
            if (string.IsNullOrWhiteSpace(errorText))
            {
                errorText = Loc.Instance.CommonError;
            }

            AppDiagnostics.Error("Onboarding", $"Onboarding template build op='{progress.OperationId}' failed: {errorText}");
            ClearTemplateBuildProgress();
            IsCancelingTemplateBuild = false;
            IsCreatingTemplate = false;
            CurrentStep = OnboardingStep.TemplateGuide;
            _showErrorDialog(errorText);
            return;
        }

        AppDiagnostics.Debug("Onboarding", $"Onboarding template build op='{progress.OperationId}' completed.");
        IsCancelingTemplateBuild = false;
        TemplateBuildProgressPercent = 100;
        _customCreatedTemplateName = createdTemplate?.Name
            ?? (!string.IsNullOrWhiteSpace(progress.TargetName) ? progress.TargetName : fallbackTargetName);
        CurrentStep = OnboardingStep.Ready;
        await _refreshStateAsync();
        OnPropertyChanged(nameof(SummaryDefaultTemplateName));
    }

    private static bool IsCleanTemplateReady(BuildProgressInfo progress)
    {
        return string.Equals(progress.StageKey, "TemplateStep.Ready", StringComparison.OrdinalIgnoreCase)
            && string.IsNullOrWhiteSpace(progress.ErrorMessage);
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

    private async Task PollHostRemediationProgressAsync(string? operationId)
    {
        const int MaxConsecutivePollFailures = 6;

        var cts = new CancellationTokenSource();
        _envRemediationPollCts?.Cancel();
        _envRemediationPollCts?.Dispose();
        _envRemediationPollCts = cts;
        CancellationToken ct = cts.Token;

        int consecutiveFailures = 0;
        try
        {
            while (!ct.IsCancellationRequested)
            {
                await Task.Delay(EnvRemediationPollInterval, ct);
                IpcResponse pollResponse = await _backend.SendAsync(
                    new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommands.GetHostRemediationProgress),
                    ct);

                if (!pollResponse.Success)
                {
                    consecutiveFailures++;
                    AppDiagnostics.Warning(
                        "Onboarding",
                        $"GetHostRemediationProgress failed ({consecutiveFailures}/{MaxConsecutivePollFailures}): {pollResponse.ErrorMessage}");
                    if (consecutiveFailures >= MaxConsecutivePollFailures)
                    {
                        IsRemediatingEnvironment = false;
                        EnvRemediationErrorMessage = pollResponse.ErrorMessage ?? Loc.Instance.CommonError;
                        EnvSubState = _hostPrerequisites is not null
                            ? ResolveEnvSubStateForReport(_hostPrerequisites)
                            : EnvSetupSubState.AutoFix;
                        return;
                    }

                    continue;
                }

                consecutiveFailures = 0;
                if (pollResponse.HostPrerequisites is HostPrerequisiteReport latestReport)
                {
                    _hostPrerequisites = latestReport;
                    NotifyHostEnvironmentRowsChanged();
                }

                if (pollResponse.HostRemediationProgress is HostRemediationProgress progress)
                {
                    if (!string.IsNullOrWhiteSpace(operationId)
                        && !string.IsNullOrWhiteSpace(progress.OperationId)
                        && !string.Equals(operationId, progress.OperationId, StringComparison.Ordinal))
                    {
                        if (progress.IsRunning)
                        {
                            operationId = progress.OperationId;
                            _activeEnvRemediationOpId = progress.OperationId;
                            if (string.Equals(_handledEnvRemediationOpId, progress.OperationId, StringComparison.Ordinal))
                            {
                                _handledEnvRemediationOpId = null;
                            }

                            ApplyEnvRemediationProgress(progress);
                            continue;
                        }

                        if (!pollResponse.IsHostRemediationInProgress)
                        {
                            await FinishPollingWithoutMatchingOperationAsync(pollResponse);
                            return;
                        }

                        continue;
                    }

                    ApplyEnvRemediationProgress(progress);
                    if (progress.IsCompleted)
                    {
                        await HandleHostRemediationFinishedAsync(progress);
                        return;
                    }
                }
                else if (!pollResponse.IsHostRemediationInProgress)
                {
                    await FinishPollingWithoutMatchingOperationAsync(pollResponse);
                    return;
                }
            }
        }
        catch (OperationCanceledException)
        {
        }
        finally
        {
            if (ReferenceEquals(_envRemediationPollCts, cts))
            {
                _envRemediationPollCts = null;
            }

            cts.Dispose();
        }
    }

    private async Task FinishPollingWithoutMatchingOperationAsync(IpcResponse pollResponse)
    {
        _activeEnvRemediationOpId = null;
        IsRemediatingEnvironment = false;
        if (pollResponse.IsHostEnvironmentReady)
        {
            await CompleteEnvironmentSetupReadyAsync();
        }
        else if (_hostPrerequisites is not null)
        {
            EnvSubState = ResolveEnvSubStateForReport(_hostPrerequisites);
        }
        else
        {
            EnvSubState = EnvSetupSubState.AutoFix;
        }
    }

    private async Task HandleHostRemediationFinishedAsync(HostRemediationProgress progress)
    {
        if (!string.IsNullOrWhiteSpace(progress.OperationId))
        {
            if (string.Equals(_handledEnvRemediationOpId, progress.OperationId, StringComparison.Ordinal))
            {
                return;
            }

            _handledEnvRemediationOpId = progress.OperationId;
        }

        _isFinishingEnvRemediation = true;
        try
        {
            _activeEnvRemediationOpId = null;
            IsRemediatingEnvironment = false;

            if (progress.UpdatedReport is HostPrerequisiteReport updatedReport)
            {
                _hostPrerequisites = updatedReport;
                NotifyHostEnvironmentRowsChanged();
            }

            if (!progress.Succeeded)
            {
                EnvRemediationErrorMessage = progress.ErrorMessage ?? Loc.Instance.CommonError;
                EnvSubState = progress.RequiresReboot
                    ? EnvSetupSubState.RebootRequired
                    : (_hostPrerequisites is not null
                        ? ResolveEnvSubStateForReport(_hostPrerequisites)
                        : EnvSetupSubState.AutoFix);
                if (EnvSubState == EnvSetupSubState.RebootRequired)
                {
                    await _refreshStateAsync();
                }

                return;
            }

            EnvRemediationErrorMessage = string.Empty;
            EnvRemediationPercent = 100;
            if (progress.RequiresReboot || _hostPrerequisites?.IsRebootPending == true)
            {
                EnvSubState = EnvSetupSubState.RebootRequired;
                await _refreshStateAsync();
                return;
            }

            if (progress.RecoveredWithoutReboot || _hostPrerequisites?.IsRuntimeReady == true)
            {
                await CompleteEnvironmentSetupReadyAsync();
                return;
            }

            EnvSubState = _hostPrerequisites is not null
                ? ResolveEnvSubStateForReport(_hostPrerequisites)
                : EnvSetupSubState.AutoFix;
        }
        finally
        {
            _isFinishingEnvRemediation = false;
        }
    }

    private async Task CompleteEnvironmentSetupReadyAsync()
    {
        await _refreshStateAsync();
        if (IsEnvironmentOnlyMode)
        {
            _showToast(Loc.Instance.EnvSetupHotRecoveredToastTitle, Loc.Instance.EnvSetupHotRecoveredToastBody);
            _dismissEnvironmentStepForSession?.Invoke();
            return;
        }

        CurrentStep = !string.IsNullOrWhiteSpace(_builtBaseImageId)
            ? OnboardingStep.TemplateGuide
            : OnboardingStep.SelectIso;
    }

    private HostPrerequisiteItem? FindPrereqItem(PrerequisiteCheckId id)
    {
        if (_hostPrerequisites is null)
        {
            return null;
        }

        for (int i = 0; i < _hostPrerequisites.Items.Count; i++)
        {
            if (_hostPrerequisites.Items[i].Id == id)
            {
                return _hostPrerequisites.Items[i];
            }
        }

        return null;
    }

    private void NotifyHostEnvironmentRowsChanged()
    {
        OnPropertyChanged(nameof(CanStartEnvRemediation));
        OnPropertyChanged(nameof(IsEnvOsPassed));
        OnPropertyChanged(nameof(IsEnvOsFailed));
        OnPropertyChanged(nameof(EnvOsValueText));
        OnPropertyChanged(nameof(IsEnvVirtPassed));
        OnPropertyChanged(nameof(IsEnvVirtFailed));
        OnPropertyChanged(nameof(EnvVirtValueText));
        OnPropertyChanged(nameof(IsEnvVmpPassed));
        OnPropertyChanged(nameof(IsEnvVmpWarn));
        OnPropertyChanged(nameof(EnvVmpValueText));
        OnPropertyChanged(nameof(EnvPrimaryActionLabel));
    }

    internal static EnvSetupSubState ResolveEnvSubStateForReport(HostPrerequisiteReport report)
    {
        if (report.IsRebootPending)
        {
            return EnvSetupSubState.RebootRequired;
        }

        if (report.CanAutoRemediate)
        {
            return EnvSetupSubState.AutoFix;
        }

        for (int i = 0; i < report.Items.Count; i++)
        {
            HostPrerequisiteItem item = report.Items[i];
            if (item.Status == PrerequisiteStatus.Passed || item.Severity != PrerequisiteSeverity.RuntimeRequired)
            {
                continue;
            }

            if (item.Reason == PrerequisiteReason.BiosVirtualizationDisabled)
            {
                return EnvSetupSubState.ManualBios;
            }

            if (item.Reason == PrerequisiteReason.NestedVirtualizationUnavailable)
            {
                return EnvSetupSubState.ManualNested;
            }
        }

        return EnvSetupSubState.ManualRepair;
    }

    internal static string FormatHostOsSummary(HostPrerequisiteReport? report)
    {
        if (report is null)
        {
            return Loc.GetApp("EnvSetup.EditionWindows11");
        }

        string editionLabel = report.OsEditionKey switch
        {
            "Home" => Loc.GetApp("EnvSetup.EditionHome"),
            "Pro" => Loc.GetApp("EnvSetup.EditionPro"),
            "ProWorkstation" => Loc.GetApp("EnvSetup.EditionProWorkstations"),
            "ProEducation" => Loc.GetApp("EnvSetup.EditionProEducation"),
            "Enterprise" => Loc.GetApp("EnvSetup.EditionEnterprise"),
            "IoTEnterprise" => Loc.GetApp("EnvSetup.EditionIoTEnterprise"),
            "Education" => Loc.GetApp("EnvSetup.EditionEducation"),
            _ => Loc.GetApp("EnvSetup.EditionWindows11"),
        };

        return report.OsBuildNumber > 0
            ? $"{editionLabel} {report.OsBuildNumber}"
            : editionLabel;
    }

    private async Task RunInitialUpdateCheckAsync()
    {
        int checkGen = ++_updateCheckGeneration;
        int pollGen = _pollingGeneration;
        var cts = new CancellationTokenSource(UpdateCheckTimeout);
        _updateCheckCts?.Cancel();
        _updateCheckCts?.Dispose();
        _updateCheckCts = cts;
        _isRunningInitialUpdateCheck = true;

        try
        {
            if (_refreshUpdateStatusAsync is not null)
            {
                UpdateStateSnapshot status = await _refreshUpdateStatusAsync(cts.Token);
                if (_disposed || checkGen != _updateCheckGeneration || pollGen != _pollingGeneration || CurrentStep != OnboardingStep.UpdateCheck)
                {
                    return;
                }

                _updateSnapshot = status;
                NotifyOnboardingUpdatePropertiesChanged();

                if (status.Phase is UpdatePhase.DisabledUnsupported
                        or UpdatePhase.UpToDate
                        or UpdatePhase.ChannelAheadOfStable
                    || !status.AutoCheckEnabled
                    || _wasJustUpdatedThisSession
                    || !string.IsNullOrWhiteSpace(status.JustUpdatedFromVersion))
                {
                    CompleteUpdateCheckAndAdvance();
                    return;
                }

                if (status.Phase is UpdatePhase.Available or UpdatePhase.ReadyToRestart)
                {
                    UpdateSubState = OnboardingUpdateSubState.Available;
                    NotifyOnboardingUpdatePropertiesChanged();
                    return;
                }

                if (status.Phase is UpdatePhase.Downloading or UpdatePhase.Verifying or UpdatePhase.Applying)
                {
                    UpdateSubState = OnboardingUpdateSubState.Downloading;
                    NotifyOnboardingUpdatePropertiesChanged();
                    return;
                }
            }

            if (_wasJustUpdatedThisSession || _checkForOnboardingUpdateAsync is null)
            {
                CompleteUpdateCheckAndAdvance();
                return;
            }

            UpdateStateSnapshot checkedSnap = await _checkForOnboardingUpdateAsync(false, cts.Token);
            if (_disposed || checkGen != _updateCheckGeneration || pollGen != _pollingGeneration || CurrentStep != OnboardingStep.UpdateCheck)
            {
                return;
            }

            _updateSnapshot = checkedSnap;
            NotifyOnboardingUpdatePropertiesChanged();

            if (checkedSnap.Phase is UpdatePhase.Available or UpdatePhase.ReadyToRestart)
            {
                UpdateSubState = OnboardingUpdateSubState.Available;
                NotifyOnboardingUpdatePropertiesChanged();
                return;
            }

            if (checkedSnap.Phase is UpdatePhase.Downloading or UpdatePhase.Verifying or UpdatePhase.Applying)
            {
                UpdateSubState = OnboardingUpdateSubState.Downloading;
                NotifyOnboardingUpdatePropertiesChanged();
                return;
            }

            CompleteUpdateCheckAndAdvance();
        }
        catch (OperationCanceledException)
        {
            if (!_disposed && checkGen == _updateCheckGeneration && pollGen == _pollingGeneration && CurrentStep == OnboardingStep.UpdateCheck)
            {
                CompleteUpdateCheckAndAdvance();
            }
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            AppDiagnostics.Debug("Onboarding", $"Initial onboarding update check skipped: {ex.Message}");
            if (!_disposed && checkGen == _updateCheckGeneration && pollGen == _pollingGeneration && CurrentStep == OnboardingStep.UpdateCheck)
            {
                CompleteUpdateCheckAndAdvance();
            }
        }
        finally
        {
            if (checkGen == _updateCheckGeneration)
            {
                _isRunningInitialUpdateCheck = false;
            }

            if (ReferenceEquals(_updateCheckCts, cts))
            {
                _updateCheckCts = null;
            }

            cts.Dispose();
        }
    }

    internal Task ApplyConfirmedOnboardingUpdateAsync()
    {
        return ApplyOnboardingUpdateCoreAsync(skipConfirmationGate: true);
    }

    private async Task ApplyOnboardingUpdateCoreAsync(bool skipConfirmationGate = false)
    {
        if (_isApplyingOnboardingUpdate || _applyUpdateAndRestartAsync is null || CurrentStep != OnboardingStep.UpdateCheck)
        {
            return;
        }

        int checkGen = _updateCheckGeneration;
        int pollGen = _pollingGeneration;
        _autoApplyWhenReady = false;
        _isApplyingOnboardingUpdate = true;
        UpdateSubState = OnboardingUpdateSubState.Downloading;
        NotifyOnboardingUpdatePropertiesChanged();

        try
        {
            UpdateApplyLaunchResult? result = await _applyUpdateAndRestartAsync(skipConfirmationGate);
            if (_disposed || checkGen != _updateCheckGeneration || pollGen != _pollingGeneration || CurrentStep != OnboardingStep.UpdateCheck)
            {
                return;
            }

            if (result is null)
            {
                // Handled interactively by Safety Gate A/B modal dialog; return calmly to Ready/Available.
                _isApplyingOnboardingUpdate = false;
                UpdateSubState = OnboardingUpdateSubState.Available;
                NotifyOnboardingUpdatePropertiesChanged();
                return;
            }

            switch (result.Status)
            {
                case UpdateApplyLaunchStatus.Launched:
                    // TrayDaemonHost / Setup closes the app and relaunches after upgrading.
                    break;

                case UpdateApplyLaunchStatus.UserCancelled:
                    _isApplyingOnboardingUpdate = false;
                    UpdateSubState = OnboardingUpdateSubState.Available;
                    NotifyOnboardingUpdatePropertiesChanged();
                    _showToast(Loc.Instance.SettingsSectionUpdates, Loc.GetApp("Update.CancelledToast"));
                    break;

                case UpdateApplyLaunchStatus.StagedFileMissing:
                    _isApplyingOnboardingUpdate = false;
                    OnboardingUpdateErrorMessage = Loc.GetApp("Update.StagedMissingToast");
                    UpdateSubState = OnboardingUpdateSubState.Error;
                    NotifyOnboardingUpdatePropertiesChanged();
                    break;

                default:
                    _isApplyingOnboardingUpdate = false;
                    OnboardingUpdateErrorMessage = string.IsNullOrWhiteSpace(result.ErrorMessage)
                        ? Loc.GetApp("Update.ErrorGeneric")
                        : result.ErrorMessage;
                    UpdateSubState = OnboardingUpdateSubState.Error;
                    NotifyOnboardingUpdatePropertiesChanged();
                    break;
            }
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            _isApplyingOnboardingUpdate = false;
            AppDiagnostics.Warning("Onboarding", "Applying onboarding update failed.", ex);
            if (!_disposed && checkGen == _updateCheckGeneration && pollGen == _pollingGeneration && CurrentStep == OnboardingStep.UpdateCheck)
            {
                OnboardingUpdateErrorMessage = string.IsNullOrWhiteSpace(ex.Message)
                    ? Loc.GetApp("Update.ErrorGeneric")
                    : ex.Message;
                UpdateSubState = OnboardingUpdateSubState.Error;
                NotifyOnboardingUpdatePropertiesChanged();
            }
        }
    }

    private void CancelUpdateCheckCore()
    {
        _updateCheckGeneration++;
        _isRunningInitialUpdateCheck = false;
        _autoApplyWhenReady = false;
        _isAwaitingOnboardingDownload = false;
        _isApplyingOnboardingUpdate = false;
        _updateCheckCts?.Cancel();
        _updateCheckCts?.Dispose();
        _updateCheckCts = null;
    }

    private void CompleteUpdateCheckAndAdvance()
    {
        if (_advanceFromUpdateCheck is not null)
        {
            _advanceFromUpdateCheck();
        }
        else
        {
            EnterStandardOnboarding();
        }
    }

    private void NotifyOnboardingUpdatePropertiesChanged()
    {
        OnPropertyChanged(nameof(IsUpdateInProgress));
        OnPropertyChanged(nameof(IsOnboardingUpdateReady));
        OnPropertyChanged(nameof(IsOnboardingUpdateVerifyingOrApplying));
        OnPropertyChanged(nameof(CanStartOnboardingUpdate));
        OnPropertyChanged(nameof(CanCancelOnboardingUpdateDownload));
        OnPropertyChanged(nameof(OnboardingUpdateCurrentVersionText));
        OnPropertyChanged(nameof(OnboardingUpdateTargetVersionText));
        OnPropertyChanged(nameof(OnboardingUpdateVersionTransitionText));
        OnPropertyChanged(nameof(HasOnboardingUpdateSize));
        OnPropertyChanged(nameof(OnboardingUpdateSizeText));
        OnPropertyChanged(nameof(OnboardingUpdatePrimaryActionLabel));
        OnPropertyChanged(nameof(OnboardingUpdateDownloadingHeading));
        OnPropertyChanged(nameof(OnboardingUpdateProgressPercent));
        OnPropertyChanged(nameof(OnboardingUpdateProgressPercentText));
        OnPropertyChanged(nameof(IsOnboardingUpdatePercentVisible));
        OnPropertyChanged(nameof(IsOnboardingUpdateProgressIndeterminate));
        OnPropertyChanged(nameof(OnboardingUpdateProgressStatusText));
    }

    private static bool IsElevationRequired(IpcResponse response)
    {
        return string.Equals(response.ErrorCode, IpcErrorCodes.ElevationRequired, StringComparison.OrdinalIgnoreCase);
    }
}
