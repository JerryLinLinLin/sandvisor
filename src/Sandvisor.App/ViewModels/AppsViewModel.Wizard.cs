using System.Collections.ObjectModel;
using Avalonia.Media;
using Avalonia.Media.Imaging;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using Sandvisor.App.Localization;
using Sandvisor.App.Services;
using Sandvisor.Core.Localization;
using Sandvisor.Core.Models;
using Sandvisor.Core.Protocols;
using Sandvisor.Core.Software;

namespace Sandvisor.App.ViewModels;

public sealed record WizardTemplateOption(
    string TemplateId,
    string Name,
    int DependentSandboxCount,
    bool IsInstallingAppendable = false)
{
    public bool HasDependentSandboxes => !IsInstallingAppendable && DependentSandboxCount > 0;

    public bool ShowStatusTag => IsInstallingAppendable || DependentSandboxCount > 0;

    public string StatusTagText => IsInstallingAppendable
        ? Loc.Instance.AppsWizardTemplateInstallingTag
        : DependentSandboxCount > 0
            ? Loc.FormatApp("Apps.WizardTemplateDependentBadgeFormat", DependentSandboxCount)
            : string.Empty;

    public string DisplayLabel => IsInstallingAppendable
        ? $"{Name} ({Loc.Instance.AppsWizardTemplateInstallingTag})"
        : Name;
}

public sealed record WizardBaseImageOption(string BaseImageId, string Name);

public sealed partial class AppsViewModel
{
    private sealed record PendingWizardAppRegistration(
        StorePackage Package,
        string TemplateName,
        AppLaunchModePreference LaunchMode,
        NetworkProfileConfig? Network,
        bool BehaviorMonitoring,
        bool CreateDesktopShortcut,
        bool CreateStartMenuShortcut);

    /// <summary>
    /// Where the wizard installs to. A new template has no ID yet, and a copy has the ID of the template it is made from.
    /// </summary>
    private sealed record WizardInstallTarget(
        string? TemplateId,
        string TemplateName,
        string? NewTemplateBaseImageId = null,
        string? CloneName = null)
    {
        public bool CreatesTemplate => TemplateId is null || CloneName is not null;

        public string FinalName => CloneName ?? TemplateName;
    }

    /// <param name="FirstAppId">The app that the wizard offers to start, if any app was added.</param>
    /// <param name="FirstAppName">The name of that app.</param>
    /// <param name="Note">Names the installed tools that have nothing to open from the Apps page, if there are any.</param>
    private sealed record AddedWizardApps(string? FirstAppId, string? FirstAppName, string? Note);

    private const string PendingNewTemplateBucketKey = "__pending_new_template__";

    private CancellationTokenSource? _wizardInstallCts;
    private bool _wizardActiveTemplateBuild;
    private string? _wizardActiveSoftwareJobTemplateId;
    private readonly Dictionary<string, List<PendingWizardAppRegistration>> _pendingAppRegistrations = new(StringComparer.OrdinalIgnoreCase);

    // What the user chose for apps that could not be installed, so that a retry does not ask again.
    private readonly List<PendingWizardAppRegistration> _failedAppRegistrations = [];
    private TemplateSoftwareJobState? _wizardJob;
    private int _wizardFirstJobStep;
    private bool _hasUnseenFailedApps;
    private NetworkProfileConfig? _wizardCustomNetwork;
    private string? _wizardCompletedFirstAppId;
    private string? _wizardCompletedFirstAppName;
    private bool _step2PinnedTargetCaptured;
    private bool _step2PinnedCreateNewTemplate;
    private string? _step2PinnedTemplateId;
    private string _step2PinnedTemplateName = string.Empty;
    private bool _step2PinnedCloneTemplate;
    private string _step2PinnedCloneName = string.Empty;
    private bool _step2PinnedWasAppendable;
    private string _step2PinnedNewTemplateName = string.Empty;
    private string? _step2PinnedBaseImageId;
    private bool _isWizardStep2Submitting;
    private Func<string?>? _blockingCurrentUserSidProvider;

    public ObservableCollection<WizardTemplateOption> WizardTemplateOptions { get; } = [];

    public ObservableCollection<WizardBaseImageOption> WizardBaseImageOptions { get; } = [];

    public SoftwareStoreViewModel WizardStore { get; }

    public ObservableCollection<InstallStepItem> WizardProgressSteps { get; } = [];

    public SoftwareJobResultViewModel WizardResult { get; }

    [ObservableProperty]
    public partial bool IsAddAppWizardOpen { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsWizardStep1))]
    [NotifyPropertyChangedFor(nameof(IsWizardStep2))]
    [NotifyPropertyChangedFor(nameof(IsWizardStep3))]
    [NotifyPropertyChangedFor(nameof(IsWizardStep1Done))]
    [NotifyPropertyChangedFor(nameof(IsWizardStep2Done))]
    [NotifyPropertyChangedFor(nameof(IsWizardStep3Done))]
    [NotifyPropertyChangedFor(nameof(IsWizardInstallRunning))]
    [NotifyPropertyChangedFor(nameof(CanStopWizardInstall))]
    [NotifyPropertyChangedFor(nameof(ShowWizardResult))]
    [NotifyPropertyChangedFor(nameof(ShowWizardProgressPanel))]
    [NotifyPropertyChangedFor(nameof(CanLockWizardTemplate))]
    [NotifyPropertyChangedFor(nameof(ShowWizardLaunchNowButton))]
    public partial int WizardStep { get; set; } = 1;

    public bool IsWizardStep1 => WizardStep == 1;

    public bool IsWizardStep2 => WizardStep == 2;

    public bool IsWizardStep3 => WizardStep == 3;

    public bool IsWizardStep1Done => WizardStep > 1;

    public bool IsWizardStep2Done => WizardStep > 2;

    public bool IsWizardStep3Done => WizardStep == 3 && IsWizardInstallCompleted;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsWizardTemplateExisting))]
    [NotifyPropertyChangedFor(nameof(IsWizardTemplateNew))]
    [NotifyPropertyChangedFor(nameof(CanWizardAdvanceFromStep1))]
    [NotifyPropertyChangedFor(nameof(ShowWizardAppendToActiveHint))]
    [NotifyPropertyChangedFor(nameof(WizardStep1FooterHint))]
    [NotifyPropertyChangedFor(nameof(WizardStep2PrimaryLabel))]
    public partial bool WizardCreateNewTemplate { get; set; }

    public bool IsWizardTemplateExisting => !WizardCreateNewTemplate;

    public bool IsWizardTemplateNew => WizardCreateNewTemplate;

    public bool HasWizardExistingTemplates => WizardTemplateOptions.Count > 0;

    public string? WizardExistingTemplateDisabledTooltip => HasWizardExistingTemplates
        ? null
        : Loc.Instance.AppsWizardTemplateNoExistingHint;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(CanWizardAdvanceFromStep1))]
    [NotifyPropertyChangedFor(nameof(ShowWizardAppendToActiveHint))]
    [NotifyPropertyChangedFor(nameof(WizardStep1FooterHint))]
    [NotifyPropertyChangedFor(nameof(WizardStep2PrimaryLabel))]
    public partial WizardTemplateOption? WizardSelectedTemplate { get; set; }

    [ObservableProperty]
    public partial string WizardNewTemplateName { get; set; } = string.Empty;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(CanWizardAdvanceFromStep1))]
    public partial WizardBaseImageOption? WizardSelectedBaseImage { get; set; }

    public bool CanWizardAdvanceFromStep1 => WizardStore.HasSelection
        && (WizardCreateNewTemplate
            ? (!string.IsNullOrWhiteSpace(WizardNewTemplateName) && WizardSelectedBaseImage is not null)
            : WizardSelectedTemplate is not null);

    public bool ShowWizardAppendToActiveHint => !WizardCreateNewTemplate
        && WizardSelectedTemplate is { IsInstallingAppendable: true }
        && !AreAllWizardSelectionsInstalled();

    public string WizardStep1FooterHint => AreAllWizardSelectionsInstalled()
        ? Loc.Instance.AppsWizardAlreadyInstalledFooter
        : Loc.Instance.AppsWizardWillInstallFooter;

    public string WizardStep2PrimaryLabel => AreAllWizardSelectionsInstalled()
        ? Loc.Instance.AppsWizardAddButton
        : Loc.Instance.AppsWizardInstallButton;

    public string WizardStep2TargetSummaryText => !_step2PinnedTargetCaptured
        ? string.Empty
        : _step2PinnedCreateNewTemplate
            ? Loc.FormatApp("Apps.WizardStep2TargetNewFormat", _step2PinnedNewTemplateName)
            : _step2PinnedCloneTemplate
                ? Loc.FormatApp("Apps.WizardStep2TargetCloneFormat", _step2PinnedTemplateName, _step2PinnedCloneName)
                : Loc.FormatApp("Apps.WizardStep2TargetExistingFormat", _step2PinnedTemplateName);

    public bool HasWizardStep2TargetSummary => !string.IsNullOrWhiteSpace(WizardStep2TargetSummaryText);

    // Step 2 setup options
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsWizardLifeAsk))]
    [NotifyPropertyChangedFor(nameof(IsWizardLifeTemp))]
    [NotifyPropertyChangedFor(nameof(IsWizardLifePersist))]
    public partial AppLaunchModePreference WizardDefaultLaunchMode { get; set; }

    public bool IsWizardLifeAsk => WizardDefaultLaunchMode == AppLaunchModePreference.Ask;

    public bool IsWizardLifeTemp => WizardDefaultLaunchMode == AppLaunchModePreference.Ephemeral;

    public bool IsWizardLifePersist => WizardDefaultLaunchMode == AppLaunchModePreference.Persistent;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsWizardNetOffline))]
    [NotifyPropertyChangedFor(nameof(IsWizardNetInternet))]
    [NotifyPropertyChangedFor(nameof(IsWizardNetCustom))]
    public partial NetworkIsolationMode WizardNetworkMode { get; set; } = NetworkIsolationMode.InternetOnly;

    public bool IsWizardNetOffline => WizardNetworkMode == NetworkIsolationMode.AirGapped;

    public bool IsWizardNetInternet => WizardNetworkMode == NetworkIsolationMode.InternetOnly;

    public bool IsWizardNetCustom => WizardNetworkMode is NetworkIsolationMode.StandardNat or NetworkIsolationMode.Transparent or NetworkIsolationMode.VpnTunnel;

    [ObservableProperty]
    public partial bool WizardBehaviorMonitoring { get; set; }

    [ObservableProperty]
    public partial bool WizardCreateDesktopShortcut { get; set; } = true;

    [ObservableProperty]
    public partial bool WizardCreateStartMenuShortcut { get; set; } = true;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasWizardPreviewIcon))]
    [NotifyPropertyChangedFor(nameof(ShowWizardPreviewLightPlate))]
    [NotifyPropertyChangedFor(nameof(ShowWizardPreviewBareIcon))]
    public partial IImage? WizardPreviewAppIcon { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(ShowWizardPreviewLightPlate))]
    [NotifyPropertyChangedFor(nameof(ShowWizardPreviewBareIcon))]
    public partial bool WizardPreviewNeedsLightBackdrop { get; set; }

    public bool HasWizardPreviewIcon => WizardPreviewAppIcon is not null;

    public bool ShowWizardPreviewLightPlate => HasWizardPreviewIcon && WizardPreviewNeedsLightBackdrop;

    public bool ShowWizardPreviewBareIcon => HasWizardPreviewIcon && !WizardPreviewNeedsLightBackdrop;

    [ObservableProperty]
    public partial string WizardSelectedSummaryText { get; set; } = string.Empty;

    // Step 3 install state
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsWizardInstallRunning))]
    [NotifyPropertyChangedFor(nameof(CanStopWizardInstall))]
    public partial bool IsWizardInstallInFlight { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsWizardStep3Done))]
    [NotifyPropertyChangedFor(nameof(IsWizardInstallRunning))]
    [NotifyPropertyChangedFor(nameof(CanStopWizardInstall))]
    [NotifyPropertyChangedFor(nameof(ShowWizardResult))]
    [NotifyPropertyChangedFor(nameof(ShowWizardProgressPanel))]
    [NotifyPropertyChangedFor(nameof(ShowWizardDoneText))]
    [NotifyPropertyChangedFor(nameof(CanLockWizardTemplate))]
    [NotifyPropertyChangedFor(nameof(ShowWizardLaunchNowButton))]
    [NotifyPropertyChangedFor(nameof(WizardLaunchNowLabel))]
    public partial bool IsWizardInstallCompleted { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasWizardInstallError))]
    [NotifyPropertyChangedFor(nameof(IsWizardInstallRunning))]
    [NotifyPropertyChangedFor(nameof(CanStopWizardInstall))]
    public partial string? WizardInstallError { get; set; }

    /// <summary>
    /// Gets or sets the line that names installed packages with nothing to show on the Apps page.
    /// </summary>
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasWizardCompletedNote))]
    public partial string? WizardCompletedNote { get; set; }

    public bool HasWizardCompletedNote => !string.IsNullOrWhiteSpace(WizardCompletedNote);

    public bool HasWizardInstallError => !string.IsNullOrWhiteSpace(WizardInstallError);

    public bool IsWizardInstallRunning => IsWizardInstallInFlight && WizardStep == 3 && !IsWizardInstallCompleted && !HasWizardInstallError;

    /// <summary>
    /// Gets whether the last step shows what became of each app. Apps that were already installed need no software job
    /// and only get the plain text.
    /// </summary>
    public bool ShowWizardResult => IsWizardStep3 && IsWizardInstallCompleted && WizardResult.HasResult;

    public bool ShowWizardProgressPanel => IsWizardStep3 && !ShowWizardResult;

    public bool ShowWizardDoneText => IsWizardInstallCompleted && !WizardResult.HasResult;

    public string WizardProgressTitle => _wizardJob is { IsRunning: true } job
        ? SoftwareJobText.GetStage(job)
        : Loc.Instance.AppsWizardProgressTitle;

    public string WizardProgressDetail => _wizardJob is { IsRunning: true } job
        ? SoftwareJobText.GetStageDetail(job)
        : Loc.Instance.AppsWizardProgressSub;

    /// <summary>
    /// Gets whether there is still something to stop. After that the template only gets ready again.
    /// </summary>
    public bool CanStopWizardInstall => IsWizardInstallRunning && _wizardJob is null or { CanCancel: true };

    public string StopWizardInstallText => _wizardJob is null
        ? Loc.Instance.CommonCancel
        : Loc.Instance.SoftwareStoreStopInstallAction;

    public bool CanLockWizardTemplate => ShowWizardResult && WizardResult.Job is { AutoSealed: false };

    public bool ShowWizardLaunchNowButton => IsWizardInstallCompleted
        && !CanLockWizardTemplate
        && !string.IsNullOrWhiteSpace(_wizardCompletedFirstAppId);

    public string WizardLaunchNowLabel => string.IsNullOrWhiteSpace(_wizardCompletedFirstAppName)
        ? Loc.Instance.AppsLaunchAction
        : Loc.FormatApp("Apps.WizardLaunchNowFormat", _wizardCompletedFirstAppName);

    [ObservableProperty]
    public partial bool IsBackgroundAppInstallActive { get; set; }

    [ObservableProperty]
    public partial string BackgroundAppInstallLabel { get; set; } = string.Empty;

    private void DisposeWizard()
    {
        _wizardInstallCts?.Cancel();
        _wizardInstallCts?.Dispose();
        _wizardInstallCts = null;
        _pendingAppRegistrations.Clear();
        WizardStore.SelectionChanged -= NotifyWizardSelectionChanged;
        WizardStore.Dispose();
    }

    private static bool IsJobPhaseAppendable(TemplateSoftwareJobState? job) =>
        job is { CanAppend: true, AutoSeal: true, CanViewDetails: true };

    private void RefreshWizardTemplatesFromState(SandvisorStateDocument state, bool forceRefresh = false)
    {
        string? prevTplId = WizardSelectedTemplate?.TemplateId;
        var desiredTemplates = new List<WizardTemplateOption>();

        TemplateSoftwareJobState? activeJob = _activeTemplateSoftwareJob is { IsRunning: true } j ? j : null;
        bool activeJobAppendable = IsJobPhaseAppendable(activeJob);

        var maintenanceTemplateIds = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        for (int r = 0; r < _lastRunning.Count; r++)
        {
            if (_lastRunning[r].IsTemplateMaintenance && !string.IsNullOrWhiteSpace(_lastRunning[r].TemplateId))
            {
                maintenanceTemplateIds.Add(_lastRunning[r].TemplateId!);
            }
        }

        for (int i = 0; i < state.Templates.Count; i++)
        {
            SoftwareTemplateRecord tpl = state.Templates[i];
            if (GuestEnvironmentCompatibility.IsTemplateOutdated(state, tpl))
            {
                continue;
            }

            bool isTargetOfActiveJob = activeJob is not null
                && string.Equals(activeJob.TemplateId, tpl.Id, StringComparison.OrdinalIgnoreCase);

            // Any template with an active software job is either reusable via append (pre-seal AutoSeal+visible)
            // or excluded entirely (rebooting/scanning/finalizing, non-AutoSeal Templates Store job, or another user's job).
            if (isTargetOfActiveJob)
            {
                if (activeJobAppendable)
                {
                    desiredTemplates.Add(new WizardTemplateOption(
                        tpl.Id,
                        tpl.Name,
                        DependentSandboxCount: 0,
                        IsInstallingAppendable: true));
                }

                continue;
            }

            // Exclude templates currently under interactive maintenance or unsealed drafts.
            if (!tpl.IsSealedReadOnly || maintenanceTemplateIds.Contains(tpl.Id))
            {
                continue;
            }

            // Count both persistent profiles and currently running ephemeral sandboxes referencing this template.
            var dependentIds = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            for (int s = 0; s < state.Sandboxes.Count; s++)
            {
                if (string.Equals(state.Sandboxes[s].TemplateId, tpl.Id, StringComparison.OrdinalIgnoreCase))
                {
                    dependentIds.Add(state.Sandboxes[s].Id);
                }
            }

            for (int r = 0; r < _lastRunning.Count; r++)
            {
                if (!_lastRunning[r].IsTemplateMaintenance
                    && string.Equals(_lastRunning[r].TemplateId, tpl.Id, StringComparison.OrdinalIgnoreCase))
                {
                    dependentIds.Add(_lastRunning[r].SandboxId);
                }
            }

            desiredTemplates.Add(new WizardTemplateOption(tpl.Id, tpl.Name, dependentIds.Count, IsInstallingAppendable: false));
        }

        bool templatesChanged = forceRefresh || desiredTemplates.Count != WizardTemplateOptions.Count;
        if (!templatesChanged)
        {
            for (int i = 0; i < desiredTemplates.Count; i++)
            {
                if (desiredTemplates[i] != WizardTemplateOptions[i])
                {
                    templatesChanged = true;
                    break;
                }
            }
        }

        if (templatesChanged)
        {
            WizardTemplateOptions.Clear();
            for (int i = 0; i < desiredTemplates.Count; i++)
            {
                WizardTemplateOptions.Add(desiredTemplates[i]);
            }

            WizardSelectedTemplate = WizardTemplateOptions.FirstOrDefault(
                    t => string.Equals(t.TemplateId, prevTplId, StringComparison.OrdinalIgnoreCase))
                ?? WizardTemplateOptions.FirstOrDefault(t => t.IsInstallingAppendable)
                ?? WizardTemplateOptions.FirstOrDefault(
                    t => string.Equals(t.TemplateId, state.Settings.DefaultTemplateId, StringComparison.OrdinalIgnoreCase))
                ?? WizardTemplateOptions.FirstOrDefault();

            OnPropertyChanged(nameof(HasWizardExistingTemplates));
            OnPropertyChanged(nameof(WizardExistingTemplateDisabledTooltip));
            OnPropertyChanged(nameof(CanWizardAdvanceFromStep1));
            OnPropertyChanged(nameof(ShowWizardAppendToActiveHint));
            OnPropertyChanged(nameof(WizardStep1FooterHint));
        }

        if (WizardTemplateOptions.Count == 0
            && !WizardCreateNewTemplate
            && !(IsAddAppWizardOpen && WizardStep == 2)
            && !TemplateBlockingDialog.IsOpen)
        {
            WizardCreateNewTemplate = true;
            RefreshWizardStoreTarget();
        }

        string? prevBaseId = WizardSelectedBaseImage?.BaseImageId;
        var desiredBaseImages = new List<WizardBaseImageOption>();
        for (int i = 0; i < state.BaseImages.Count; i++)
        {
            BaseImageRecord img = state.BaseImages[i];
            if (!GuestEnvironmentCompatibility.IsBaseImageOutdated(img))
            {
                desiredBaseImages.Add(new WizardBaseImageOption(img.Id, img.Name));
            }
        }

        bool baseImagesChanged = desiredBaseImages.Count != WizardBaseImageOptions.Count;
        if (!baseImagesChanged)
        {
            for (int i = 0; i < desiredBaseImages.Count; i++)
            {
                if (desiredBaseImages[i] != WizardBaseImageOptions[i])
                {
                    baseImagesChanged = true;
                    break;
                }
            }
        }

        if (baseImagesChanged)
        {
            WizardBaseImageOptions.Clear();
            for (int i = 0; i < desiredBaseImages.Count; i++)
            {
                WizardBaseImageOptions.Add(desiredBaseImages[i]);
            }

            WizardSelectedBaseImage = WizardBaseImageOptions.FirstOrDefault(
                    b => string.Equals(b.BaseImageId, prevBaseId, StringComparison.OrdinalIgnoreCase))
                ?? WizardBaseImageOptions.FirstOrDefault();
        }

        if (IsAddAppWizardOpen && WizardStep == 1)
        {
            RefreshWizardStoreTarget();
        }
    }

    private SoftwareTemplateRecord? FindTemplate(string? templateId) => _lastState?.Templates.FirstOrDefault(
        template => string.Equals(template.Id, templateId, StringComparison.OrdinalIgnoreCase));

    /// <summary>
    /// Marks the apps that the chosen template already has, or is about to get from a running install.
    /// </summary>
    private void RefreshWizardStoreTarget()
    {
        SoftwareTemplateRecord? template = WizardCreateNewTemplate ? null : FindTemplate(WizardSelectedTemplate?.TemplateId);
        WizardStore.SetTarget(template, isReadOnly: false);
        WizardStore.SetQueuedPackages(CollectQueuedPackageIds(template?.Id));
        WizardStore.CanOpenDesktop = CanStartManualInstall();
        NotifyWizardSelectionChanged();
    }

    private HashSet<string> CollectQueuedPackageIds(string? templateId)
    {
        var queuedIds = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        if (_activeTemplateSoftwareJob is { IsRunning: true } job
            && string.Equals(job.TemplateId, templateId, StringComparison.OrdinalIgnoreCase))
        {
            for (int i = 0; i < job.Items.Count; i++)
            {
                TemplateSoftwareJobItemState item = job.Items[i];
                if (item.Kind == TemplateSoftwareOperationKind.Install
                    && item.Status is not TemplateSoftwareJobItemStatus.Failed and not TemplateSoftwareJobItemStatus.Canceled)
                {
                    queuedIds.Add(item.WingetId);
                }
            }
        }

        return queuedIds;
    }

    private void NotifyWizardSelectionChanged()
    {
        OnPropertyChanged(nameof(CanWizardAdvanceFromStep1));
        OnPropertyChanged(nameof(ShowWizardAppendToActiveHint));
        OnPropertyChanged(nameof(WizardStep1FooterHint));
        OnPropertyChanged(nameof(WizardStep2PrimaryLabel));
    }

    private void RefreshWizardPreviewIcon()
    {
        SelectedAppPreviewItem? first = WizardStore.SelectedPreviewIcons.FirstOrDefault();
        WizardPreviewAppIcon = first?.IconBitmap;
        WizardPreviewNeedsLightBackdrop = first?.NeedsLightBackdrop == true;
    }

    private bool AreAllWizardSelectionsInstalled()
    {
        return !WizardCreateNewTemplate
            && WizardSelectedTemplate is { IsInstallingAppendable: false }
            && AreAllInstalledOnSealedTemplate(WizardSelectedTemplate.TemplateId, WizardStore.SelectedPackages);
    }

    private bool AreAllInstalledOnSealedTemplate(string templateId, IReadOnlyList<StorePackage> packages)
    {
        return packages.Count > 0
            && FindTemplate(templateId) is { IsSealedReadOnly: true, SoftwareInventory: { } inventory }
            && packages.All(package => inventory.Any(
                entry => string.Equals(entry.WingetId, package.WingetId, StringComparison.OrdinalIgnoreCase)));
    }

    [RelayCommand]
    private void OpenAddAppWizard()
    {
        if (!CanAddApps)
        {
            return;
        }

        IsHiddenAppsPopoverOpen = false;
        if (_hasUnseenFailedApps && !IsWizardInstallInFlight && FindTemplate(WizardResult.Job?.TemplateId) is not null)
        {
            // An install in the background left failed apps. Show them once, so that the user can retry them without
            // choosing their settings again.
            _hasUnseenFailedApps = false;
            WizardStep = 3;
            IsAddAppWizardOpen = true;
            return;
        }

        // Always open a fresh Step 1 selection screen — never trap the user on an older Step 3 progress screen.
        // Active background installs continue running uninterrupted and stay visible as installing tiles in AppsView.
        if (_lastState is not null)
        {
            RefreshWizardTemplatesFromState(_lastState, forceRefresh: true);
        }

        WizardStep = 1;
        if (!IsWizardInstallInFlight)
        {
            ClearWizardResult();
        }

        _step2PinnedTargetCaptured = false;
        _step2PinnedCloneTemplate = false;
        _step2PinnedCloneName = string.Empty;
        TemplateBlockingDialog.Close();
        WizardCreateNewTemplate = WizardTemplateOptions.Count == 0;
        WizardNewTemplateName = string.Empty;
        ResetLaunchSetup();

        WizardStore.Open(template: null, isReadOnly: false);
        RefreshWizardStoreTarget();
        IsAddAppWizardOpen = true;
    }

    /// <summary>
    /// Resets the settings for new apps. The wizard and the window for newly found apps share them and are never open
    /// at the same time.
    /// </summary>
    private void ResetLaunchSetup()
    {
        AppDefaultSettings defaults = AppDefaults;
        NetworkProfileConfig network = DefaultAppNetwork;
        WizardDefaultLaunchMode = defaults.LaunchMode;
        WizardNetworkMode = network.Mode;
        _wizardCustomNetwork = KeepCustomNetwork(network);
        WizardBehaviorMonitoring = defaults.EnableBehaviorMonitoring;
        WizardCreateDesktopShortcut = defaults.CreateDesktopShortcut;
        WizardCreateStartMenuShortcut = defaults.CreateStartMenuShortcut;
    }

    [RelayCommand]
    private void CloseAddAppWizard()
    {
        if (IsWizardInstallRunning)
        {
            RunWizardInBackground();
            return;
        }

        _step2PinnedTargetCaptured = false;
        _step2PinnedCloneTemplate = false;
        _step2PinnedCloneName = string.Empty;
        TemplateBlockingDialog.Close();
        IsAddAppWizardOpen = false;
    }

    [RelayCommand]
    private async Task CancelAddAppWizardAsync()
    {
        if (_wizardActiveSoftwareJobTemplateId is { } jobTemplateId)
        {
            // The installed apps stay, and the job goes on until the template is locked again. So the wizard keeps
            // following it, adds the installed apps and shows what became of the others.
            await StopSoftwareJobAsync(jobTemplateId);
            return;
        }

        bool cancelTemplateBuild = _wizardActiveTemplateBuild;
        CancellationTokenSource? ctsToCancel = _wizardInstallCts;
        _wizardInstallCts = null;
        _step2PinnedTargetCaptured = false;
        _step2PinnedCloneTemplate = false;
        _step2PinnedCloneName = string.Empty;
        TemplateBlockingDialog.Close();
        IsWizardInstallInFlight = false;
        IsBackgroundAppInstallActive = false;
        BackgroundAppInstallLabel = string.Empty;
        _pendingAppRegistrations.Clear();
        WizardStep = 1;
        IsAddAppWizardOpen = false;
        ctsToCancel?.Cancel();

        if (_lastState is not null)
        {
            ReconcileAppsFromState(_lastState, _lastRunning);
        }

        try
        {
            if (cancelTemplateBuild)
            {
                _ = await _backend.SendAsync(
                    new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommands.CancelTemplateBuild));
            }

            await _refreshStateAsync();
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            // Best-effort cancellation on backend.
            _ = ex;
        }
    }

    private async Task StopSoftwareJobAsync(string templateId)
    {
        try
        {
            IpcResponse response = await _backend.SendAsync(
                new IpcRequest(
                    Guid.NewGuid().ToString("N"),
                    IpcCommands.ModifyTemplateSoftwareJob,
                    ModifyTemplateSoftwareJob: new ModifyTemplateSoftwareJobRequest(templateId, TemplateSoftwareJobActions.CancelAll)));
            if (response.TemplateSoftwareJob is { } job)
            {
                _publishSoftwareJob(job);
            }

            if (!response.Success)
            {
                _ui.ShowErrorDialog(response.ErrorMessage ?? Loc.Instance.CommonError);
            }
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            _ui.ShowErrorDialog(ex.Message);
        }
    }

    [RelayCommand]
    private async Task LockWizardTemplateAsync()
    {
        if (WizardResult.Job is not { } job)
        {
            return;
        }

        IsAddAppWizardOpen = false;
        await _templateActions.LockAsync(job.TemplateId, job.TemplateName);
    }

    [RelayCommand]
    private void RunWizardInBackground()
    {
        bool wasAlreadyBackgrounded = IsBackgroundAppInstallActive;
        IsBackgroundAppInstallActive = true;
        IsAddAppWizardOpen = false;
        if (_lastState is not null)
        {
            ReconcileAppsFromState(_lastState, _lastRunning);
        }

        if (!wasAlreadyBackgrounded)
        {
            _ui.ShowInfoToast(
                Loc.GetApp("Apps.ToastBackgroundInstall"),
                Loc.GetApp("Apps.ToastBackgroundInstallBody"));
        }
    }

    [RelayCommand]
    private void SelectWizardTemplateExisting()
    {
        if (WizardTemplateOptions.Count > 0 && WizardCreateNewTemplate)
        {
            WizardCreateNewTemplate = false;
            RefreshWizardStoreTarget();
        }
    }

    [RelayCommand]
    private void SelectWizardTemplateNew()
    {
        if (!WizardCreateNewTemplate)
        {
            WizardCreateNewTemplate = true;
            RefreshWizardStoreTarget();
        }
    }

    partial void OnWizardSelectedTemplateChanged(WizardTemplateOption? value) => RefreshWizardStoreTarget();

    partial void OnWizardSelectedBaseImageChanged(WizardBaseImageOption? value) =>
        WizardStore.CanOpenDesktop = CanStartManualInstall();

    partial void OnIsAddAppWizardOpenChanged(bool value)
    {
        if (!value)
        {
            WizardStore.Close();
        }
    }

    partial void OnWizardStepChanged(int value) => WizardStore.CloseDetail();

    partial void OnWizardNewTemplateNameChanged(string value) => OnPropertyChanged(nameof(CanWizardAdvanceFromStep1));

    internal void SetBlockingCurrentUserSidProviderForTesting(Func<string?>? sidProvider)
    {
        _blockingCurrentUserSidProvider = sidProvider;
    }

    [RelayCommand]
    private void WizardGoNext()
    {
        if (!CanWizardAdvanceFromStep1)
        {
            return;
        }

        IReadOnlyList<StorePackage> picked = WizardStore.SelectedPackages;
        if (picked.Count == 0)
        {
            return;
        }

        bool createNewTpl = WizardCreateNewTemplate;
        WizardTemplateOption? selectedTemplate = WizardSelectedTemplate;
        string? sourceTemplateId = selectedTemplate?.TemplateId;
        string sourceTemplateName = selectedTemplate?.Name ?? string.Empty;
        bool sourceWasAppendable = selectedTemplate?.IsInstallingAppendable ?? false;

        bool requiresTemplateModification = !createNewTpl
            && !sourceWasAppendable
            && !string.IsNullOrWhiteSpace(sourceTemplateId)
            && !AreAllInstalledOnSealedTemplate(sourceTemplateId, picked);

        if (requiresTemplateModification && _lastState is not null)
        {
            IReadOnlyList<TemplateBlockingSandboxItem> blockers = TemplateBlockingDialogViewModel.CollectBlockingSandboxes(
                _lastState,
                _lastRunning,
                sourceTemplateId!,
                _blockingCurrentUserSidProvider?.Invoke());
            if (blockers.Count > 0)
            {
                string defaultCloneName = BuildDefaultCloneTemplateName(sourceTemplateName, picked);
                TemplateBlockingDialog.Open(
                    templateId: sourceTemplateId!,
                    templateName: sourceTemplateName,
                    defaultCloneName: defaultCloneName,
                    blockingSandboxes: blockers,
                    onResolvedAsync: resolution =>
                    {
                        AdvanceToWizardStep2(
                            picked,
                            cloneTemplate: resolution.CloneTemplate,
                            cloneTemplateName: resolution.CloneTemplateName,
                            explicitCreateNewTemplate: createNewTpl,
                            explicitSourceTemplateId: sourceTemplateId,
                            explicitSourceTemplateName: sourceTemplateName,
                            explicitSourceWasAppendable: sourceWasAppendable);
                        return Task.CompletedTask;
                    });
                return;
            }
        }

        AdvanceToWizardStep2(
            picked,
            cloneTemplate: false,
            cloneTemplateName: null,
            explicitCreateNewTemplate: createNewTpl,
            explicitSourceTemplateId: sourceTemplateId,
            explicitSourceTemplateName: sourceTemplateName,
            explicitSourceWasAppendable: sourceWasAppendable);
    }

    private void AdvanceToWizardStep2(
        IReadOnlyList<StorePackage> picked,
        bool cloneTemplate,
        string? cloneTemplateName,
        bool? explicitCreateNewTemplate = null,
        string? explicitSourceTemplateId = null,
        string? explicitSourceTemplateName = null,
        bool? explicitSourceWasAppendable = null)
    {
        // Pin Step 1 target template selection so background polling transitions while on Step 2 cannot silently retarget Install!
        _step2PinnedTargetCaptured = true;
        _step2PinnedCreateNewTemplate = explicitCreateNewTemplate ?? WizardCreateNewTemplate;
        _step2PinnedTemplateId = explicitSourceTemplateId ?? WizardSelectedTemplate?.TemplateId;
        _step2PinnedTemplateName = !string.IsNullOrWhiteSpace(explicitSourceTemplateName)
            ? explicitSourceTemplateName
            : (WizardSelectedTemplate?.Name ?? string.Empty);
        _step2PinnedCloneTemplate = !_step2PinnedCreateNewTemplate && cloneTemplate;
        _step2PinnedCloneName = _step2PinnedCloneTemplate
            ? (!string.IsNullOrWhiteSpace(cloneTemplateName)
                ? cloneTemplateName.Trim()
                : BuildDefaultCloneTemplateName(_step2PinnedTemplateName, picked))
            : string.Empty;
        _step2PinnedWasAppendable = explicitSourceWasAppendable ?? (WizardSelectedTemplate?.IsInstallingAppendable ?? false);
        _step2PinnedNewTemplateName = WizardNewTemplateName.Trim();
        _step2PinnedBaseImageId = WizardSelectedBaseImage?.BaseImageId;

        if (picked.Count > 0)
        {
            RefreshWizardPreviewIcon();
            WizardSelectedSummaryText = string.Join(", ", picked.Select(static p => p.DisplayName));
        }

        OnPropertyChanged(nameof(WizardStep2TargetSummaryText));
        OnPropertyChanged(nameof(HasWizardStep2TargetSummary));
        WizardStep = 2;
    }

    private static string BuildDefaultCloneTemplateName(string sourceTemplateName, IReadOnlyList<StorePackage> picked)
    {
        string suffix = picked.Count > 0 ? picked[0].DisplayName : string.Empty;
        string candidate = string.IsNullOrWhiteSpace(suffix)
            ? SandvisorLocalizer.Format("Templates.CloneNameFormat", sourceTemplateName)
            : $"{sourceTemplateName} ({suffix})";
        return candidate.Length > ResourceNameValidator.MaxLength
            ? candidate[..ResourceNameValidator.MaxLength].TrimEnd()
            : candidate;
    }

    [RelayCommand]
    private void WizardGoBack()
    {
        if (WizardStep == 2)
        {
            ReturnToWizardStep1();
        }
    }

    private void ReturnToWizardStep1()
    {
        _step2PinnedTargetCaptured = false;
        _step2PinnedCloneTemplate = false;
        _step2PinnedCloneName = string.Empty;
        TemplateBlockingDialog.Close();
        OnPropertyChanged(nameof(WizardStep2TargetSummaryText));
        OnPropertyChanged(nameof(HasWizardStep2TargetSummary));
        WizardStep = 1;
        if (_lastState is not null)
        {
            RefreshWizardTemplatesFromState(_lastState);
        }

        if (WizardTemplateOptions.Count == 0 && !WizardCreateNewTemplate)
        {
            WizardCreateNewTemplate = true;
            RefreshWizardStoreTarget();
        }
    }

    [RelayCommand]
    private void SetWizardLifeAsk() => WizardDefaultLaunchMode = AppLaunchModePreference.Ask;

    [RelayCommand]
    private void SetWizardLifeTemp() => WizardDefaultLaunchMode = AppLaunchModePreference.Ephemeral;

    [RelayCommand]
    private void SetWizardLifePersist() => WizardDefaultLaunchMode = AppLaunchModePreference.Persistent;

    [RelayCommand]
    private void SetWizardNetOffline()
    {
        WizardNetworkMode = NetworkIsolationMode.AirGapped;
        _wizardCustomNetwork = new NetworkProfileConfig(NetworkIsolationMode.AirGapped);
    }

    [RelayCommand]
    private void SetWizardNetInternet()
    {
        WizardNetworkMode = NetworkIsolationMode.InternetOnly;
        _wizardCustomNetwork = new NetworkProfileConfig(NetworkIsolationMode.InternetOnly);
    }

    [RelayCommand]
    private async Task OpenWizardCustomNetworkAsync()
    {
        NetworkProfileConfig seed = _wizardCustomNetwork ?? new NetworkProfileConfig(NetworkIsolationMode.StandardNat);
        await _openCustomNetworkAsync(seed, applied =>
        {
            _wizardCustomNetwork = applied;
            WizardNetworkMode = applied.Mode;
        });
    }

    [RelayCommand(AllowConcurrentExecutions = true)]
    private async Task StartWizardInstallAsync()
    {
        if (_isWizardStep2Submitting)
        {
            return;
        }

        IReadOnlyList<StorePackage> picked = WizardStore.SelectedPackages;
        if (picked.Count == 0)
        {
            return;
        }

        // Resolve immutable target snapshot captured when leaving Step 1 (prevents background polling from retargeting Step 2!).
        bool createNewTpl = _step2PinnedTargetCaptured ? _step2PinnedCreateNewTemplate : WizardCreateNewTemplate;
        string? sourceTemplateId = _step2PinnedTargetCaptured ? _step2PinnedTemplateId : WizardSelectedTemplate?.TemplateId;
        string sourceTemplateName = _step2PinnedTargetCaptured ? _step2PinnedTemplateName : (WizardSelectedTemplate?.Name ?? string.Empty);
        bool sourceCloneChosen = _step2PinnedTargetCaptured && _step2PinnedCloneTemplate;
        string sourceCloneName = _step2PinnedTargetCaptured ? _step2PinnedCloneName : string.Empty;
        bool sourceWasAppendable = _step2PinnedTargetCaptured ? _step2PinnedWasAppendable : (WizardSelectedTemplate?.IsInstallingAppendable ?? false);
        string newTemplateName = _step2PinnedTargetCaptured ? _step2PinnedNewTemplateName : WizardNewTemplateName.Trim();
        string? selectedBaseImageId = _step2PinnedTargetCaptured ? _step2PinnedBaseImageId : WizardSelectedBaseImage?.BaseImageId;

        // If the user pinned an actively-installing template on Step 1 and it has since entered Rebooting/Scanning/Finalizing,
        // stop cleanly instead of silently installing into another template or failing cryptically.
        if (!createNewTpl
            && sourceWasAppendable
            && !string.IsNullOrWhiteSpace(sourceTemplateId)
            && !(IsJobPhaseAppendable(_activeTemplateSoftwareJob)
                && string.Equals(_activeTemplateSoftwareJob?.TemplateId, sourceTemplateId, StringComparison.OrdinalIgnoreCase)))
        {
            ReturnToWizardStep1();
            _ui.ShowErrorDialog(SandvisorLocalizer.Get("ServiceErr.SoftwareJobNotRunning"));
            return;
        }

        bool alreadyInstalled = !createNewTpl
            && !sourceWasAppendable
            && !string.IsNullOrWhiteSpace(sourceTemplateId)
            && AreAllInstalledOnSealedTemplate(sourceTemplateId, picked);
        bool appendToActive = !createNewTpl
            && !alreadyInstalled
            && sourceWasAppendable
            && !string.IsNullOrWhiteSpace(sourceTemplateId)
            && IsJobPhaseAppendable(_activeTemplateSoftwareJob)
            && string.Equals(_activeTemplateSoftwareJob?.TemplateId, sourceTemplateId, StringComparison.OrdinalIgnoreCase);
        bool needsClone = !createNewTpl
            && !alreadyInstalled
            && !appendToActive
            && sourceCloneChosen;

        NetworkProfileConfig? configuredNetwork = _wizardCustomNetwork ?? new NetworkProfileConfig(WizardNetworkMode);
        AppLaunchModePreference launchMode = WizardDefaultLaunchMode;
        bool behaviorMonitoring = WizardBehaviorMonitoring;
        bool createDesktopShortcut = WizardCreateDesktopShortcut;
        bool createStartMenuShortcut = WizardCreateStartMenuShortcut;
        string effectiveCloneName = !string.IsNullOrWhiteSpace(sourceCloneName)
            ? sourceCloneName
            : BuildDefaultCloneTemplateName(sourceTemplateName, picked);
        string displayTemplateName = createNewTpl
            ? newTemplateName
            : needsClone
                ? effectiveCloneName
                : sourceTemplateName;

        List<PendingWizardAppRegistration> registrations =
        [
            .. picked.Select(package => new PendingWizardAppRegistration(
                package,
                displayTemplateName,
                launchMode,
                configuredNetwork,
                behaviorMonitoring,
                createDesktopShortcut,
                createStartMenuShortcut)),
        ];

        // Fast path 1: Already-installed direct registration on a sealed template (never disturbs an in-flight background install on another template).
        if (alreadyInstalled && !string.IsNullOrWhiteSpace(sourceTemplateId))
        {
            string installedTemplateId = sourceTemplateId;
            if (IsWizardInstallInFlight)
            {
                _isWizardStep2Submitting = true;
                try
                {
                    _ = await PersistRegistrationsAndShortcutsAsync(installedTemplateId, registrations, CancellationToken.None);
                    await _refreshStateAsync();
                    _step2PinnedTargetCaptured = false;
                    IsAddAppWizardOpen = false;
                    _ui.ShowInfoToast(
                        Loc.Instance.AppsWizardProgressDoneTitle,
                        string.Join(", ", picked.Select(static p => p.DisplayName)));
                }
                catch (Exception ex) when (ex is not OutOfMemoryException)
                {
                    _ui.ShowErrorDialog(ex.Message);
                }
                finally
                {
                    _isWizardStep2Submitting = false;
                }

                return;
            }

            _isWizardStep2Submitting = true;
            _step2PinnedTargetCaptured = false;
            ClearWizardResult();
            ShowWizardProgress("Apps.WizardProgressStepShortcuts");

            try
            {
                ShowAddedApps(await PersistRegistrationsAndShortcutsAsync(installedTemplateId, registrations, CancellationToken.None));
                InstallStepItem.SetActive(WizardProgressSteps, WizardProgressSteps.Count);
                await _refreshStateAsync();
                IsWizardInstallCompleted = true;
            }
            catch (Exception ex) when (ex is not OutOfMemoryException)
            {
                WizardInstallError = ex.Message;
            }
            finally
            {
                IsWizardInstallInFlight = false;
                _isWizardStep2Submitting = false;
            }

            return;
        }

        // Fast path 2: Appending additional apps into an already-running pre-seal installation queue!
        if (appendToActive && !string.IsNullOrWhiteSpace(sourceTemplateId))
        {
            string appendTemplateId = sourceTemplateId;
            if (IsWizardInstallInFlight && !IsInstallingInto(appendTemplateId))
            {
                // The wizard follows one install at a time. Following this job would abandon the apps of the other one.
                ShowInstallAlreadyRunningError(BackgroundAppInstallLabel);
                return;
            }

            List<TemplateSoftwareOperationRequest> appendOps = BuildMissingInstallOperations(appendTemplateId, picked, includeQueuedActiveJob: true);
            _isWizardStep2Submitting = true;
            try
            {
                if (appendOps.Count > 0)
                {
                    IpcResponse modResp = await _backend.SendAsync(
                        new IpcRequest(
                            Guid.NewGuid().ToString("N"),
                            IpcCommands.ModifyTemplateSoftwareJob,
                            ModifyTemplateSoftwareJob: new ModifyTemplateSoftwareJobRequest(
                                appendTemplateId,
                                TemplateSoftwareJobActions.Append,
                                Operations: appendOps)));
                    if (!modResp.Success)
                    {
                        if (modResp.TemplateSoftwareJob is { } latestJob)
                        {
                            _publishSoftwareJob(latestJob);
                        }

                        ReturnToWizardStep1();
                        if (_lastState is not null)
                        {
                            ReconcileAppsFromState(_lastState, _lastRunning);
                        }

                        _ui.ShowErrorDialog(modResp.ErrorMessage ?? Loc.Instance.CommonError);
                        return;
                    }

                    if (modResp.TemplateSoftwareJob is { } updatedJob)
                    {
                        _publishSoftwareJob(updatedJob);
                    }
                }

                _step2PinnedTargetCaptured = false;
                AddPendingRegistrations(appendTemplateId, registrations);
                UpdateBackgroundInstallLabelFromPending();

                if (_lastState is not null)
                {
                    ReconcileAppsFromState(_lastState, _lastRunning);
                }

                // If our Apps wizard monitor loop is ALREADY running for this exact template, just re-attach to Step 3!
                if (IsWizardInstallInFlight
                    && string.Equals(_wizardActiveSoftwareJobTemplateId, appendTemplateId, StringComparison.OrdinalIgnoreCase))
                {
                    WizardInstallError = null;
                    IsWizardInstallCompleted = false;
                    WizardStep = 3;
                    _ = _refreshStateAsync();
                    return;
                }
            }
            finally
            {
                _isWizardStep2Submitting = false;
            }

            // Otherwise (job was originally started from Templates Software Store), attach a monitor loop for this template.
            ClearWizardResult();
            await RunWizardInstallAsync(
                "Apps.WizardProgressStepTemplate",
                firstJobStep: 0,
                appendTemplateId,
                _ => Task.FromResult((appendTemplateId, true)));
            return;
        }

        await InstallAsync(
            new WizardInstallTarget(
                createNewTpl ? null : sourceTemplateId,
                createNewTpl ? newTemplateName : sourceTemplateName,
                NewTemplateBaseImageId: createNewTpl ? selectedBaseImageId : null,
                CloneName: needsClone ? effectiveCloneName : null),
            registrations);
    }

    /// <summary>
    /// Installs the failed apps of the shown result again, into the same template and with the settings chosen before.
    /// </summary>
    private async Task RetryFailedAppsAsync(IReadOnlyList<TemplateSoftwareOperationRequest> operations)
    {
        if (WizardResult.Job is not { } job || operations.Count == 0)
        {
            return;
        }

        await InstallAsync(
            new WizardInstallTarget(job.TemplateId, job.TemplateName),
            [
                .. _failedAppRegistrations.Where(registration => operations.Any(operation =>
                    string.Equals(operation.WingetId, registration.Package.WingetId, StringComparison.OrdinalIgnoreCase))),
            ],
            operations);
    }

    private async Task InstallAsync(
        WizardInstallTarget target,
        IReadOnlyList<PendingWizardAppRegistration> registrations,
        IReadOnlyList<TemplateSoftwareOperationRequest>? retriedOperations = null)
    {
        // Guard: Never cancel an in-flight background install or create orphan templates when another software job is already running.
        if (IsWizardInstallInFlight || _activeTemplateSoftwareJob is { IsRunning: true })
        {
            ShowInstallAlreadyRunningError(!string.IsNullOrWhiteSpace(_activeTemplateSoftwareJob?.TemplateName)
                ? _activeTemplateSoftwareJob.TemplateName
                : BackgroundAppInstallLabel);
            return;
        }

        // Safety re-check, strictly after the active-job guard so the user is never asked to remove sandboxes for an
        // install that is then rejected: a sandbox that uses the template can have started while the user set up the apps
        // or looked at the result. It needs the same choice as in the first step.
        if (target is { TemplateId: { } existingTemplateId, CloneName: null }
            && _lastState is not null
            && TemplateBlockingDialogViewModel.FindActiveCompatibleTemplate(_lastState, existingTemplateId) is not null)
        {
            IReadOnlyList<TemplateBlockingSandboxItem> liveBlockers = TemplateBlockingDialogViewModel.CollectBlockingSandboxes(
                _lastState,
                _lastRunning,
                existingTemplateId,
                _blockingCurrentUserSidProvider?.Invoke());
            if (liveBlockers.Count > 0)
            {
                string defaultCloneName = BuildDefaultCloneTemplateName(
                    target.TemplateName,
                    [.. registrations.Select(static registration => registration.Package)]);
                TemplateBlockingDialog.Open(
                    templateId: existingTemplateId,
                    templateName: target.TemplateName,
                    defaultCloneName: defaultCloneName,
                    blockingSandboxes: liveBlockers,
                    onResolvedAsync: resolution =>
                    {
                        // Not awaited, so that the dialog's ConfirmCommand ends when the dialog closes and not when the
                        // install does.
                        _ = InstallAsync(
                            resolution.CloneTemplate
                                ? target with { CloneName = resolution.CloneTemplateName ?? defaultCloneName }
                                : target,
                            registrations,
                            retriedOperations);
                        return Task.CompletedTask;
                    });
                return;
            }
        }

        if (retriedOperations is null)
        {
            ClearWizardResult();
        }

        string bucketKey = target.CreatesTemplate ? PendingNewTemplateBucketKey : target.TemplateId!;
        AddPendingRegistrations(
            bucketKey,
            [.. registrations.Select(registration => registration with { TemplateName = target.FinalName })]);
        UpdateBackgroundInstallLabelFromPending();
        if (_lastState is not null)
        {
            ReconcileAppsFromState(_lastState, _lastRunning);
        }

        _step2PinnedTargetCaptured = false;
        await RunWizardInstallAsync(
            target.TemplateId is null
                ? "Apps.WizardProgressStepCreate"
                : target.CloneName is not null
                    ? "Apps.WizardProgressStepClone"
                    : "Apps.WizardProgressStepTemplate",
            firstJobStep: target.CreatesTemplate ? 1 : 0,
            bucketKey,
            ct => StartInstallJobAsync(target, bucketKey, registrations, retriedOperations, ct));
    }

    private void ShowInstallAlreadyRunningError(string runningName) =>
        _ui.ShowErrorDialog(SandvisorLocalizer.Format(
            "ServiceErr.SoftwareJobAlreadyRunning",
            string.IsNullOrWhiteSpace(runningName) ? Loc.Instance.NavTemplates : runningName));

    /// <summary>
    /// Creates or copies the template if the target needs that, then starts the software job. Returns no job when the
    /// template has all the apps already.
    /// </summary>
    private async Task<(string TemplateId, bool HasJob)> StartInstallJobAsync(
        WizardInstallTarget target,
        string bucketKey,
        IReadOnlyList<PendingWizardAppRegistration> registrations,
        IReadOnlyList<TemplateSoftwareOperationRequest>? retriedOperations,
        CancellationToken ct)
    {
        string? templateId = target.TemplateId;
        if (templateId is null)
        {
            templateId = await CreateWizardTemplateAsync(target, ct);
        }
        else if (target.CloneName is not null)
        {
            IpcResponse cloneResp = await SendCloneTemplateAsync(templateId, target.CloneName, ct);
            templateId = cloneResp is { Success: true, Template: { } clone }
                ? clone.Id
                : throw new InvalidOperationException(cloneResp.ErrorMessage ?? Loc.Instance.CommonError);
        }

        InstallStepItem.SetActive(WizardProgressSteps, _wizardFirstJobStep);
        IReadOnlyList<TemplateSoftwareOperationRequest> operations = retriedOperations
            ?? BuildMissingInstallOperations(
                templateId,
                [.. registrations.Select(static registration => registration.Package)],
                includeQueuedActiveJob: false,
                fallbackSourceTemplateId: target.TemplateId);
        if (operations.Count == 0)
        {
            MovePendingRegistrations(bucketKey, templateId);
            return (templateId, false);
        }

        IpcResponse jobResp = await _backend.SendAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommands.StartTemplateSoftwareJob,
                StartTemplateSoftwareJob: new StartTemplateSoftwareJobRequest(
                    TemplateId: templateId,
                    Operations: operations,

                    // A user who is editing the template by hand decides when that is done.
                    AutoSeal: _templateActions.GetEditorState(templateId) == TemplateEditorState.None,
                    OpenRdpAfter: false,
                    TemporaryAllowInternet: true)),
            ct);
        if (!jobResp.Success)
        {
            throw new InvalidOperationException(jobResp.ErrorMessage ?? Loc.Instance.CommonError);
        }

        // From now on the tiles find the progress of their app by the ID of the template. If the job had been refused, the
        // registrations would have to stay where the cleanup looks for them.
        MovePendingRegistrations(bucketKey, templateId);
        _wizardActiveSoftwareJobTemplateId = templateId;
        if (jobResp.TemplateSoftwareJob is { } startedJob)
        {
            if (retriedOperations is not null)
            {
                WizardResult.RetryOperationId = startedJob.OperationId;
            }

            _publishSoftwareJob(startedJob);
        }

        // A created or copied template is not in the last state yet, so its tiles and its row would be missing.
        await _refreshStateAsync();
        return (templateId, true);
    }

    private async Task<string> CreateWizardTemplateAsync(WizardInstallTarget target, CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(target.NewTemplateBaseImageId) || string.IsNullOrWhiteSpace(target.TemplateName))
        {
            throw new InvalidOperationException(Loc.Instance.CommonError);
        }

        IpcResponse createResp = await SendCreateTemplateAsync(target.TemplateName, target.NewTemplateBaseImageId, ct);
        if (!createResp.Success)
        {
            throw new InvalidOperationException(createResp.ErrorMessage ?? Loc.Instance.CommonError);
        }

        _wizardActiveTemplateBuild = true;
        try
        {
            string? templateId = await WaitForTemplateBuildCompletionAsync(createResp.Template?.Id, ct);
            return !string.IsNullOrWhiteSpace(templateId)
                ? templateId
                : throw new InvalidOperationException(Loc.Instance.CommonError);
        }
        finally
        {
            _wizardActiveTemplateBuild = false;
        }
    }

    /// <summary>
    /// Shows the progress of an install, waits for its software job, then adds the installed apps to the Apps page.
    /// </summary>
    /// <param name="firstStepKey">The label of the first step.</param>
    /// <param name="firstJobStep">The step that is shown while the job prepares the template.</param>
    /// <param name="bucketKey">The key of the registrations to drop if there is no job in the end.</param>
    /// <param name="startAsync">Makes sure that the job runs. Returns its template, and whether there is a job.</param>
    private async Task RunWizardInstallAsync(
        string firstStepKey,
        int firstJobStep,
        string bucketKey,
        Func<CancellationToken, Task<(string TemplateId, bool HasJob)>> startAsync)
    {
        _wizardFirstJobStep = firstJobStep;
        ShowWizardProgress(
            firstStepKey,
            "Apps.WizardProgressStepInstall",
            "Apps.WizardProgressStepFinalize",
            "Apps.WizardProgressStepShortcuts");

        _wizardInstallCts?.Cancel();
        _wizardInstallCts?.Dispose();
        var cts = new CancellationTokenSource();
        _wizardInstallCts = cts;
        CancellationToken ct = cts.Token;
        string? templateId = null;
        try
        {
            (templateId, bool hasJob) = await startAsync(ct);
            TemplateSoftwareJobState? finishedJob = null;
            if (hasJob)
            {
                _wizardActiveSoftwareJobTemplateId = templateId;
                finishedJob = await WaitForSoftwareJobCompletionAsync(templateId, ct);
                _wizardActiveSoftwareJobTemplateId = null;
                WizardResult.Show(finishedJob);
            }

            InstallStepItem.SetActive(WizardProgressSteps, WizardProgressSteps.Count - 1);
            await _refreshStateAsync();
            ShowAddedApps(await PersistRegistrationsAndShortcutsAsync(
                templateId,
                TakeInstalledRegistrations(templateId, finishedJob),
                ct));
            await _refreshStateAsync();

            if (ReferenceEquals(_wizardInstallCts, cts))
            {
                InstallStepItem.SetActive(WizardProgressSteps, WizardProgressSteps.Count);
                IsBackgroundAppInstallActive = false;
                BackgroundAppInstallLabel = string.Empty;
                IsWizardInstallCompleted = true;
            }

            if (!IsAddAppWizardOpen || WizardStep != 3)
            {
                _hasUnseenFailedApps = WizardResult.Items.Any(static item => item.IsFailed);
                if (finishedJob is null)
                {
                    _ui.ShowInfoToast(
                        Loc.Instance.AppsWizardProgressDoneTitle,
                        _wizardCompletedFirstAppName ?? WizardCompletedNote ?? string.Empty);
                }
            }
        }
        catch (OperationCanceledException)
        {
            if (ReferenceEquals(_wizardInstallCts, cts))
            {
                DropWizardInstall(bucketKey, templateId);
                WizardStep = 1;
            }
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            if (ReferenceEquals(_wizardInstallCts, cts))
            {
                DropWizardInstall(bucketKey, templateId);
                if (WizardResult.HasResult)
                {
                    // The apps that are installed stay, so their result stays too.
                    IsWizardInstallCompleted = true;
                }
                else
                {
                    WizardInstallError = ex.Message;
                }

                if (!IsAddAppWizardOpen || WizardStep != 3)
                {
                    _ui.ShowToast(Loc.Instance.CommonError, ex.Message, ToastSeverity.Error);
                }
                else if (WizardResult.HasResult)
                {
                    _ui.ShowErrorDialog(ex.Message);
                }
            }
        }
        finally
        {
            if (ReferenceEquals(_wizardInstallCts, cts))
            {
                _wizardActiveSoftwareJobTemplateId = null;
                IsWizardInstallInFlight = false;
                _wizardInstallCts = null;
            }

            cts.Dispose();
        }
    }

    private void DropWizardInstall(string bucketKey, string? templateId)
    {
        _pendingAppRegistrations.Remove(bucketKey);
        if (!string.IsNullOrWhiteSpace(templateId ?? _wizardActiveSoftwareJobTemplateId))
        {
            _pendingAppRegistrations.Remove((templateId ?? _wizardActiveSoftwareJobTemplateId)!);
        }

        IsBackgroundAppInstallActive = false;
        BackgroundAppInstallLabel = string.Empty;
        if (_lastState is not null)
        {
            ReconcileAppsFromState(_lastState, _lastRunning);
        }
    }

    private void ShowWizardProgress(params ReadOnlySpan<string> stepKeys)
    {
        _wizardJob = null;
        WizardInstallError = null;
        if (!WizardResult.HasResult)
        {
            // During a retry the apps that are installed already stay in the result, and so does the way to start them.
            WizardCompletedNote = null;
            _wizardCompletedFirstAppId = null;
            _wizardCompletedFirstAppName = null;
        }

        IsWizardInstallCompleted = false;
        IsWizardInstallInFlight = true;
        WizardStep = 3;
        WizardProgressSteps.Clear();
        foreach (string stepKey in stepKeys)
        {
            WizardProgressSteps.Add(new InstallStepItem(stepKey));
        }

        InstallStepItem.SetActive(WizardProgressSteps, 0);
        NotifyWizardProgressChanged();
    }

    private void ClearWizardResult()
    {
        WizardResult.Clear();
        _hasUnseenFailedApps = false;
        _failedAppRegistrations.Clear();
        IsWizardInstallCompleted = false;
    }

    /// <summary>
    /// Shows the stage of the job that the wizard waits for.
    /// </summary>
    private void SyncWizardJob(TemplateSoftwareJobState? job)
    {
        if (job is null
            || !string.Equals(job.TemplateId, _wizardActiveSoftwareJobTemplateId, StringComparison.OrdinalIgnoreCase)
            || WizardProgressSteps.Count < 4)
        {
            return;
        }

        _wizardJob = job;
        WizardProgressSteps[2].LabelKey = InstallStepItem.GetFinalizeLabelKey(job);
        InstallStepItem.SetActive(
            WizardProgressSteps,
            job.IsRunning ? Math.Max(_wizardFirstJobStep, SoftwareJobText.GetStepIndex(job)) : WizardProgressSteps.Count - 1);
        NotifyWizardProgressChanged();
    }

    private void NotifyWizardProgressChanged()
    {
        OnPropertyChanged(nameof(WizardProgressTitle));
        OnPropertyChanged(nameof(WizardProgressDetail));
        OnPropertyChanged(nameof(CanStopWizardInstall));
        OnPropertyChanged(nameof(StopWizardInstallText));
    }

    /// <summary>
    /// Returns the chosen settings of the apps that are in the template now, and keeps those of the failed apps for a retry.
    /// </summary>
    private List<PendingWizardAppRegistration> TakeInstalledRegistrations(string templateId, TemplateSoftwareJobState? job)
    {
        if (!_pendingAppRegistrations.Remove(templateId, out List<PendingWizardAppRegistration>? registrations))
        {
            return [];
        }

        SoftwareTemplateRecord? template = FindTemplate(templateId);
        List<PendingWizardAppRegistration> installed = [];
        for (int i = 0; i < registrations.Count; i++)
        {
            StorePackage package = registrations[i].Package;
            _failedAppRegistrations.RemoveAll(
                failed => string.Equals(failed.Package.WingetId, package.WingetId, StringComparison.OrdinalIgnoreCase));
            TemplateSoftwareJobItemState? item = job?.Items.FirstOrDefault(
                candidate => string.Equals(candidate.WingetId, package.WingetId, StringComparison.OrdinalIgnoreCase));
            if (item is { Status: TemplateSoftwareJobItemStatus.Failed })
            {
                _failedAppRegistrations.Add(registrations[i]);
            }
            else if (item is { IsInstalled: false })
            {
                // The user stopped it.
                continue;
            }
            else if (job is null || item is not null || IsInstalledIn(template, package))
            {
                installed.Add(registrations[i]);
            }
        }

        return installed;
    }

    /// <summary>
    /// Returns whether the template has an app that the job did not install. The user can also have removed it from the queue.
    /// </summary>
    private static bool IsInstalledIn(SoftwareTemplateRecord? template, StorePackage package) =>
        template is not null
        && FindInventoryMatch(
            template,
            package.WingetId,
            GuestAppLaunchTargetValidator.ResolveCanonicalAppKey(package.WingetId, package.DisplayName),
            package.DisplayName) is not null;

    /// <summary>
    /// The software window can install the failed apps of the wizard too, for example after a click on the notification.
    /// They still get the settings chosen in the wizard, and the wizard no longer shows them as failed.
    /// </summary>
    private void AdoptRetryOfSoftwareWindow(TemplateSoftwareJobState? job)
    {
        if (job is not { IsCompleted: true }
            || IsWizardInstallInFlight
            || WizardResult.Job is not { } shownJob
            || string.Equals(shownJob.OperationId, job.OperationId, StringComparison.Ordinal)
            || !string.Equals(shownJob.TemplateId, job.TemplateId, StringComparison.OrdinalIgnoreCase))
        {
            return;
        }

        List<PendingWizardAppRegistration> installed = _failedAppRegistrations.FindAll(registration => job.Items.Any(
            item => item.IsInstalled
                && string.Equals(item.WingetId, registration.Package.WingetId, StringComparison.OrdinalIgnoreCase)));
        if (installed.Count == 0)
        {
            return;
        }

        _failedAppRegistrations.RemoveAll(installed.Contains);
        WizardResult.RetryOperationId = job.OperationId;
        WizardResult.Show(job);
        _hasUnseenFailedApps &= WizardResult.Items.Any(static item => item.IsFailed);
        _ = AddAdoptedAppsAsync(job.TemplateId, installed);
    }

    private async Task AddAdoptedAppsAsync(string templateId, List<PendingWizardAppRegistration> registrations)
    {
        try
        {
            ShowAddedApps(await PersistRegistrationsAndShortcutsAsync(templateId, registrations, CancellationToken.None));
            await _refreshStateAsync();
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            _ui.ShowToast(Loc.Instance.CommonError, ex.Message, ToastSeverity.Error);
        }
    }

    private void ShowAddedApps(AddedWizardApps added)
    {
        if (added.FirstAppId is not null)
        {
            _wizardCompletedFirstAppId = added.FirstAppId;
            _wizardCompletedFirstAppName = added.FirstAppName;
        }

        WizardCompletedNote = added.Note ?? WizardCompletedNote;
        OnPropertyChanged(nameof(ShowWizardLaunchNowButton));
        OnPropertyChanged(nameof(WizardLaunchNowLabel));
    }

    private async Task<AddedWizardApps> PersistRegistrationsAndShortcutsAsync(
        string targetTemplateId,
        List<PendingWizardAppRegistration> registrations,
        CancellationToken ct)
    {
        string? firstAppId = null;
        string? firstAppName = null;
        List<string> namesWithoutTile = [];
        for (int i = 0; i < registrations.Count; i++)
        {
            PendingWizardAppRegistration reg = registrations[i];
            StorePackage p = reg.Package;
            string appKey = GuestAppLaunchTargetValidator.ResolveCanonicalAppKey(p.WingetId, p.DisplayName);

            SandboxAppEntry? existingUserApp = _lastState?.Apps?.FirstOrDefault(
                a => string.Equals(a.TemplateId, targetTemplateId, StringComparison.OrdinalIgnoreCase)
                    && string.Equals(a.AppKey, appKey, StringComparison.OrdinalIgnoreCase));

            TemplateSoftwareEntry? invMatch = FindTemplate(targetTemplateId) is { } tplRec
                ? FindInventoryMatch(tplRec, p.WingetId, appKey, p.DisplayName)
                : null;

            // A package picked by its typed ID has no name of its own until it is installed.
            string displayName = invMatch is not null && string.Equals(p.DisplayName, p.WingetId, StringComparison.OrdinalIgnoreCase)
                ? invMatch.DisplayName
                : p.DisplayName;

            if (existingUserApp is null && invMatch is not null && !ShouldExposeInAppsLauncher(invMatch))
            {
                // A command-line tool has nothing to open from the Apps page.
                namesWithoutTile.Add(displayName);
                continue;
            }

            var appEntry = new SandboxAppEntry(
                Id: existingUserApp?.Id ?? string.Empty,
                OwnerSid: string.Empty,
                DisplayName: displayName,
                TemplateId: targetTemplateId,
                AppKey: appKey,
                WingetId: p.WingetId,
                IconKey: p.IconKey ?? invMatch?.IconKey,
                NeedsLightBackdrop: p.NeedsLightBackdrop || (invMatch?.NeedsLightBackdrop ?? false),
                LaunchTarget: invMatch?.LaunchTarget,
                LaunchMode: reg.LaunchMode,
                BoundPersistentSandboxId: existingUserApp?.BoundPersistentSandboxId,
                ReclickMode: (existingUserApp?.ReclickMode ?? AppDefaults.ReclickMode).AlignTo(reg.LaunchMode),
                Network: reg.Network,
                EnableBehaviorMonitoring: reg.BehaviorMonitoring,
                Gpu: existingUserApp?.Gpu,
                Clipboard: existingUserApp?.Clipboard,
                BorderAccentHex: existingUserApp?.BorderAccentHex,
                IsHidden: false);

            IpcResponse saveResp = await _backend.UpsertSandboxAppAsync(appEntry, ct);
            if (!saveResp.Success || saveResp.AppEntry is null)
            {
                throw new InvalidOperationException(saveResp.ErrorMessage ?? Loc.Instance.CommonError);
            }

            string persistedAppId = saveResp.AppEntry.Id;

            await CreateAppShortcutsAsync(
                saveResp.AppEntry,
                invMatch,
                p.IconKey,
                reg.CreateDesktopShortcut,
                reg.CreateStartMenuShortcut,
                ct);

            if (firstAppId is null)
            {
                firstAppId = persistedAppId;
                firstAppName = displayName;
            }
        }

        return new AddedWizardApps(
            firstAppId,
            firstAppName,
            Note: namesWithoutTile.Count == 0
                ? null
                : Loc.FormatApp("Apps.WizardNoTileFormat", string.Join(", ", namesWithoutTile)));
    }

    private async Task CreateAppShortcutsAsync(
        SandboxAppEntry app,
        TemplateSoftwareEntry? inventoryEntry,
        string? storeIconKey,
        bool createDesktopShortcut,
        bool createStartMenuShortcut,
        CancellationToken ct)
    {
        if (!createDesktopShortcut && !createStartMenuShortcut)
        {
            return;
        }

        Bitmap? icon = _catalog.TryGetStoreIcon(storeIconKey)
            ?? await WaitForTemplateIconAsync(app.TemplateId, inventoryEntry, ct);
        _ = _shortcutService.ApplyShortcuts(app.Id, app.DisplayName, icon, createDesktopShortcut, createStartMenuShortcut);
    }

    /// <summary>
    /// Icons of software from outside the curated catalog come from the template and can arrive a moment after the
    /// install ends. A shortcut keeps the icon it is created with, so it is worth the short wait.
    /// </summary>
    private async Task<Bitmap?> WaitForTemplateIconAsync(string templateId, TemplateSoftwareEntry? entry, CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(entry?.IconKey))
        {
            return null;
        }

        for (int attempt = 0; attempt < 10; attempt++)
        {
            if (_catalog.TryGetTemplateEntryIcon(templateId, entry, out _) is { } icon)
            {
                return icon;
            }

            await Task.Delay(200, ct);
        }

        return null;
    }

    private List<TemplateSoftwareOperationRequest> BuildMissingInstallOperations(
        string targetTemplateId,
        IReadOnlyList<StorePackage> picked,
        bool includeQueuedActiveJob,
        string? fallbackSourceTemplateId = null)
    {
        var existingWingetIds = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        if (_lastState is not null)
        {
            SoftwareTemplateRecord? existingTpl = _lastState.Templates.FirstOrDefault(
                t => string.Equals(t.Id, targetTemplateId, StringComparison.OrdinalIgnoreCase)
                    || (!string.IsNullOrWhiteSpace(fallbackSourceTemplateId)
                        && string.Equals(t.Id, fallbackSourceTemplateId, StringComparison.OrdinalIgnoreCase)));
            if (existingTpl?.SoftwareInventory is { Count: > 0 } existingInv)
            {
                for (int j = 0; j < existingInv.Count; j++)
                {
                    if (!string.IsNullOrWhiteSpace(existingInv[j].WingetId))
                    {
                        existingWingetIds.Add(existingInv[j].WingetId!);
                    }
                }
            }
        }

        if (includeQueuedActiveJob)
        {
            existingWingetIds.UnionWith(CollectQueuedPackageIds(targetTemplateId));
        }

        List<TemplateSoftwareOperationRequest> ops = [];
        for (int i = 0; i < picked.Count; i++)
        {
            if (!existingWingetIds.Contains(picked[i].WingetId))
            {
                ops.Add(picked[i].ToOperation(TemplateSoftwareOperationKind.Install));
            }
        }

        return ops;
    }

    private void AddPendingRegistrations(string bucketKey, IReadOnlyList<PendingWizardAppRegistration> registrations)
    {
        if (!_pendingAppRegistrations.TryGetValue(bucketKey, out List<PendingWizardAppRegistration>? bucket))
        {
            bucket = [];
            _pendingAppRegistrations[bucketKey] = bucket;
        }

        for (int i = 0; i < registrations.Count; i++)
        {
            PendingWizardAppRegistration registration = registrations[i];
            int existingIdx = bucket.FindIndex(other => string.Equals(
                other.Package.WingetId,
                registration.Package.WingetId,
                StringComparison.OrdinalIgnoreCase));
            if (existingIdx >= 0)
            {
                bucket[existingIdx] = registration;
            }
            else
            {
                bucket.Add(registration);
            }
        }
    }

    private void MovePendingRegistrations(string fromKey, string toKey)
    {
        if (!string.Equals(fromKey, toKey, StringComparison.OrdinalIgnoreCase)
            && _pendingAppRegistrations.Remove(fromKey, out List<PendingWizardAppRegistration>? registrations))
        {
            AddPendingRegistrations(toKey, registrations);
        }
    }

    private void UpdateBackgroundInstallLabelFromPending()
    {
        List<string> names = [];
        foreach (List<PendingWizardAppRegistration> list in _pendingAppRegistrations.Values)
        {
            for (int i = 0; i < list.Count; i++)
            {
                names.Add(list[i].Package.DisplayName);
            }
        }

        BackgroundAppInstallLabel = string.Join(", ", names);
    }

    private void AppendInstallingTiles(
        List<(string Id, string DisplayName, string TemplateId, string TemplateName, string AppKey, string? WingetId, string? IconKey, bool NeedsLightBackdrop, GuestAppLaunchTarget? LaunchTarget, bool IsPersisted, AppLaunchModePreference LaunchMode, string? BoundSbId, string? BoundSbName, AppReclickPreference ReclickMode, NetworkProfileConfig? Network, bool Monitoring, GpuSettings? Gpu, ClipboardMode? Clipboard, string? BorderHex, bool IsInstalling, bool IsInstallDone, string InstallStatusText)> desired,
        HashSet<string> emittedIds,
        HashSet<string> emittedCompositeKeys)
    {
        TemplateSoftwareJobState? activeJob = _activeTemplateSoftwareJob is { IsRunning: true } j ? j : null;

        // 1. Emit installing tiles from live TemplateSoftwareJob (covers BOTH Apps Wizard AND Templates Software Store installs!).
        if (activeJob is { Items.Count: > 0 })
        {
            for (int i = 0; i < activeJob.Items.Count; i++)
            {
                TemplateSoftwareJobItemState item = activeJob.Items[i];
                if (item.Kind != TemplateSoftwareOperationKind.Install
                    || item.Status is TemplateSoftwareJobItemStatus.Failed or TemplateSoftwareJobItemStatus.Canceled)
                {
                    continue;
                }

                string appKey = GuestAppLaunchTargetValidator.ResolveCanonicalAppKey(item.WingetId, item.DisplayName);
                string composite = BuildTemplateAppCompositeKey(activeJob.TemplateId, appKey);
                if (emittedCompositeKeys.Contains(composite))
                {
                    continue;
                }

                SoftwareCatalogEntry? catalogEntry = FindCatalogEntryByWingetId(item.WingetId);
                string tileId = $"installing-{activeJob.TemplateId}-{appKey}";
                if (!emittedIds.Add(tileId))
                {
                    continue;
                }

                desired.Add((
                    tileId,
                    item.DisplayName,
                    activeJob.TemplateId,
                    activeJob.TemplateName,
                    appKey,
                    item.WingetId,
                    item.IconKey ?? catalogEntry?.IconKey,
                    catalogEntry?.NeedsLightBackdrop ?? false,
                    null,
                    false,
                    AppDefaults.LaunchMode,
                    null,
                    null,
                    AppDefaults.ReclickMode,
                    null,
                    AppDefaults.EnableBehaviorMonitoring,
                    null,
                    null,
                    null,
                    true,
                    item.IsInstalled && activeJob.Phase != TemplateSoftwareJobPhase.FinalizingTemplate,
                    ResolveInstallingStatusText(activeJob, item)));
            }
        }

        // 2. Emit pending Apps Wizard registrations that haven't entered TemplateSoftwareJob yet (e.g., while creating/cloning a template).
        foreach (KeyValuePair<string, List<PendingWizardAppRegistration>> kvp in _pendingAppRegistrations)
        {
            string bucketTemplateId = string.Equals(kvp.Key, PendingNewTemplateBucketKey, StringComparison.OrdinalIgnoreCase)
                ? string.Empty
                : kvp.Key;

            // Once the job runs, its own list says which apps are still to come.
            if (activeJob is not null && string.Equals(activeJob.TemplateId, bucketTemplateId, StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            TemplateSoftwareJobState? finishedJob = _wizardJob is { IsCompleted: true } finished
                && string.Equals(finished.TemplateId, bucketTemplateId, StringComparison.OrdinalIgnoreCase)
                    ? finished
                    : null;
            List<PendingWizardAppRegistration> regs = kvp.Value;
            for (int i = 0; i < regs.Count; i++)
            {
                PendingWizardAppRegistration reg = regs[i];
                if (finishedJob is not null
                    && !finishedJob.Items.Any(item => item.IsInstalled
                        && string.Equals(item.WingetId, reg.Package.WingetId, StringComparison.OrdinalIgnoreCase)))
                {
                    continue;
                }

                string appKey = GuestAppLaunchTargetValidator.ResolveCanonicalAppKey(reg.Package.WingetId, reg.Package.DisplayName);
                if (!string.IsNullOrEmpty(bucketTemplateId)
                    && emittedCompositeKeys.Contains(BuildTemplateAppCompositeKey(bucketTemplateId, appKey)))
                {
                    continue;
                }

                string tileId = $"installing-{(string.IsNullOrEmpty(bucketTemplateId) ? "pending" : bucketTemplateId)}-{appKey}";
                if (!emittedIds.Add(tileId))
                {
                    continue;
                }

                desired.Add((
                    tileId,
                    reg.Package.DisplayName,
                    bucketTemplateId,
                    reg.TemplateName,
                    appKey,
                    reg.Package.WingetId,
                    reg.Package.IconKey,
                    reg.Package.NeedsLightBackdrop,
                    null,
                    false,
                    reg.LaunchMode,
                    null,
                    null,
                    AppDefaults.ReclickMode.AlignTo(reg.LaunchMode),
                    reg.Network,
                    reg.BehaviorMonitoring,
                    null,
                    null,
                    null,
                    true,
                    finishedJob is not null,
                    finishedJob is not null
                        ? Loc.Instance.SoftwareStoreInstalledBadge
                        : Loc.Instance.AppsInstallingStatusPreparing));
            }
        }
    }

    private SoftwareCatalogEntry? FindCatalogEntryByWingetId(string? wingetId)
    {
        if (string.IsNullOrWhiteSpace(wingetId))
        {
            return null;
        }

        IReadOnlyList<SoftwareCatalogEntry> entries = _catalog.CurrentManifest.Entries;
        for (int i = 0; i < entries.Count; i++)
        {
            if (string.Equals(entries[i].WingetId, wingetId, StringComparison.OrdinalIgnoreCase))
            {
                return entries[i];
            }
        }

        return null;
    }

    private static string ResolveInstallingStatusText(
        TemplateSoftwareJobState job,
        TemplateSoftwareJobItemState item)
    {
        if (job.Phase is TemplateSoftwareJobPhase.PreparingVm or TemplateSoftwareJobPhase.PreparingWinGet)
        {
            return Loc.Instance.AppsInstallingStatusPreparing;
        }

        if (job.Phase == TemplateSoftwareJobPhase.FinalizingTemplate)
        {
            return SoftwareJobText.GetStage(job);
        }

        return item.Status switch
        {
            TemplateSoftwareJobItemStatus.Queued => Loc.Instance.AppsInstallingStatusQueued,
            TemplateSoftwareJobItemStatus.Installing => job.Phase == TemplateSoftwareJobPhase.StoppingQueue
                ? SoftwareJobText.GetStage(job)
                : Loc.Instance.AppsInstallingStatusInstalling,
            _ => Loc.Instance.SoftwareStoreInstalledBadge,
        };
    }

    [RelayCommand]
    private async Task LaunchWizardCompletedAppAsync()
    {
        string? appId = _wizardCompletedFirstAppId;
        IsAddAppWizardOpen = false;
        if (!string.IsNullOrWhiteSpace(appId))
        {
            await HandleExternalAppLaunchAsync(appId);
        }
    }

    private async Task<string?> WaitForTemplateBuildCompletionAsync(string? knownTemplateId, CancellationToken ct)
    {
        for (int attempt = 0; attempt < 600; attempt++)
        {
            ct.ThrowIfCancellationRequested();
            IpcResponse prog = await _backend.SendAsync(
                new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommands.GetTemplateBuildProgress),
                ct);
            if (prog.TemplateBuildProgress is { IsCompleted: true } done)
            {
                if (!string.IsNullOrWhiteSpace(done.ErrorMessage))
                {
                    throw new InvalidOperationException(done.ErrorMessage);
                }

                return !string.IsNullOrWhiteSpace(done.TargetId) ? done.TargetId : knownTemplateId;
            }

            await Task.Delay(1000, ct);
        }

        throw new TimeoutException(Loc.Instance.AppsWizardErrTemplateTimeout);
    }

    private async Task<TemplateSoftwareJobState> WaitForSoftwareJobCompletionAsync(string templateId, CancellationToken ct)
    {
        for (int attempt = 0; attempt < 1800; attempt++)
        {
            ct.ThrowIfCancellationRequested();
            IpcResponse resp = await _backend.SendAsync(
                new IpcRequest(
                    Guid.NewGuid().ToString("N"),
                    IpcCommands.GetTemplateSoftwareJobProgress,
                    TemplateId: templateId),
                ct);

            if (resp.TemplateSoftwareJob is { } job)
            {
                _publishSoftwareJob(job);
                if (job.IsCompleted)
                {
                    return job;
                }
            }

            await Task.Delay(1000, ct);
        }

        throw new TimeoutException(Loc.Instance.AppsWizardErrInstallTimeout);
    }

    private void RefreshWizardLocalizedText()
    {
        WizardStore.RefreshLocalizedText();
        if (_lastState is not null)
        {
            RefreshWizardTemplatesFromState(_lastState, forceRefresh: true);
        }

        for (int i = 0; i < WizardProgressSteps.Count; i++)
        {
            WizardProgressSteps[i].RefreshLocalizedText();
        }

        WizardResult.RefreshLocalizedText();
        NotifyWizardProgressChanged();

        TemplateBlockingDialog.RefreshLocalizedText();

        OnPropertyChanged(nameof(WizardStep1FooterHint));
        OnPropertyChanged(nameof(WizardStep2PrimaryLabel));
        OnPropertyChanged(nameof(WizardStep2TargetSummaryText));
        OnPropertyChanged(nameof(WizardLaunchNowLabel));
        OnPropertyChanged(nameof(WizardExistingTemplateDisabledTooltip));
    }
}
