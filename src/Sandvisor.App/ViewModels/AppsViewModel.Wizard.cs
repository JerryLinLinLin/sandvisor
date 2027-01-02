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

public sealed partial class WizardInstallStepItem : ObservableObject
{
    public WizardInstallStepItem(string labelKey)
    {
        LabelKey = labelKey;
        Label = Loc.GetApp(labelKey);
    }

    public string LabelKey { get; }

    [ObservableProperty]
    public partial string Label { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsPending))]
    public partial bool IsCompleted { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsPending))]
    public partial bool IsActive { get; set; }

    public bool IsPending => !IsCompleted && !IsActive;

    public void RefreshLocalizedText() => Label = Loc.GetApp(LabelKey);
}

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

    private const string PendingNewTemplateBucketKey = "__pending_new_template__";

    private CancellationTokenSource? _wizardInstallCts;
    private bool _wizardActiveTemplateBuild;
    private string? _wizardActiveSoftwareJobTemplateId;
    private readonly Dictionary<string, List<PendingWizardAppRegistration>> _pendingAppRegistrations = new(StringComparer.OrdinalIgnoreCase);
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

    public ObservableCollection<WizardInstallStepItem> WizardProgressSteps { get; } = [];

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
    public partial bool IsWizardInstallInFlight { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsWizardStep3Done))]
    [NotifyPropertyChangedFor(nameof(IsWizardInstallRunning))]
    [NotifyPropertyChangedFor(nameof(ShowWizardLaunchNowButton))]
    [NotifyPropertyChangedFor(nameof(WizardLaunchNowLabel))]
    public partial bool IsWizardInstallCompleted { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasWizardInstallError))]
    [NotifyPropertyChangedFor(nameof(IsWizardInstallRunning))]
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

    public bool ShowWizardLaunchNowButton => IsWizardInstallCompleted && !string.IsNullOrWhiteSpace(_wizardCompletedFirstAppId);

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
        job is { IsRunning: true, AutoSeal: true, CanViewDetails: true }
        && job.Phase is TemplateSoftwareJobPhase.PreparingVm
            or TemplateSoftwareJobPhase.PreparingWinGet
            or TemplateSoftwareJobPhase.RunningQueue;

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

        // Always open a fresh Step 1 selection screen — never trap the user on an older Step 3 progress screen.
        // Active background installs continue running uninterrupted and stay visible as installing tiles in AppsView.
        if (_lastState is not null)
        {
            RefreshWizardTemplatesFromState(_lastState, forceRefresh: true);
        }

        WizardStep = 1;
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
        bool cancelTemplateBuild = _wizardActiveTemplateBuild;
        string? activeJobTemplateId = _wizardActiveSoftwareJobTemplateId;
        CancellationTokenSource? ctsToCancel = _wizardInstallCts;
        _wizardInstallCts = null;
        _wizardActiveSoftwareJobTemplateId = null;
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
            else if (!string.IsNullOrWhiteSpace(activeJobTemplateId))
            {
                _ = await _backend.SendAsync(
                    new IpcRequest(
                        Guid.NewGuid().ToString("N"),
                        IpcCommands.ModifyTemplateSoftwareJob,
                        ModifyTemplateSoftwareJob: new ModifyTemplateSoftwareJobRequest(activeJobTemplateId, TemplateSoftwareJobActions.CancelAll)));
                if (string.Equals(_activeTemplateSoftwareJob?.TemplateId, activeJobTemplateId, StringComparison.OrdinalIgnoreCase))
                {
                    _activeTemplateSoftwareJob = null;
                }
            }

            await _refreshStateAsync();
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            // Best-effort cancellation on backend.
            _ = ex;
        }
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

        // Fast path 1: Already-installed direct registration on a sealed template (never disturbs an in-flight background install on another template).
        if (alreadyInstalled && !string.IsNullOrWhiteSpace(sourceTemplateId))
        {
            string installedTemplateId = sourceTemplateId;
            var directRegs = new List<PendingWizardAppRegistration>(picked.Count);
            for (int i = 0; i < picked.Count; i++)
            {
                directRegs.Add(new PendingWizardAppRegistration(
                    picked[i],
                    displayTemplateName,
                    launchMode,
                    configuredNetwork,
                    behaviorMonitoring,
                    createDesktopShortcut,
                    createStartMenuShortcut));
            }

            if (IsWizardInstallInFlight)
            {
                _isWizardStep2Submitting = true;
                try
                {
                    await PersistRegistrationsAndShortcutsAsync(installedTemplateId, directRegs, CancellationToken.None);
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
            WizardInstallError = null;
            IsWizardInstallCompleted = false;
            IsWizardInstallInFlight = true;
            WizardStep = 3;
            WizardProgressSteps.Clear();
            WizardProgressSteps.Add(new WizardInstallStepItem("Apps.WizardProgressStepShortcuts"));
            MarkWizardStepActive(0);

            try
            {
                await PersistRegistrationsAndShortcutsAsync(installedTemplateId, directRegs, CancellationToken.None);
                MarkWizardStepDone(0);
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
                            _activeTemplateSoftwareJob = latestJob.IsRunning ? latestJob : null;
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
                        _activeTemplateSoftwareJob = updatedJob;
                    }
                }

                _step2PinnedTargetCaptured = false;
                RegisterPendingAppConfigs(
                    appendTemplateId,
                    picked,
                    displayTemplateName,
                    launchMode,
                    configuredNetwork,
                    behaviorMonitoring,
                    createDesktopShortcut,
                    createStartMenuShortcut);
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
            await MonitorExistingSoftwareJobAsync(appendTemplateId);
            return;
        }

        // Guard: Never cancel an in-flight background install or create orphan templates when another software job is already running.
        if (IsWizardInstallInFlight || _activeTemplateSoftwareJob is { IsRunning: true })
        {
            string activeTplName = !string.IsNullOrWhiteSpace(_activeTemplateSoftwareJob?.TemplateName)
                ? _activeTemplateSoftwareJob.TemplateName
                : (!string.IsNullOrWhiteSpace(BackgroundAppInstallLabel) ? BackgroundAppInstallLabel : Loc.Instance.NavTemplates);
            _ui.ShowErrorDialog(SandvisorLocalizer.Format("ServiceErr.SoftwareJobAlreadyRunning", activeTplName));
            return;
        }

        // Mid-Step-2 safety re-check (strictly after the active-job guard so we never prompt to destroy sandboxes before rejecting install):
        // if the user planned to install in-place on an existing template and a new dependent sandbox started while configuring Step 2,
        // intercept cleanly with the same Proposal B blocking dialog.
        if (!createNewTpl
            && !alreadyInstalled
            && !appendToActive
            && !needsClone
            && !string.IsNullOrWhiteSpace(sourceTemplateId)
            && _lastState is not null
            && TemplateBlockingDialogViewModel.FindActiveCompatibleTemplate(_lastState, sourceTemplateId) is not null)
        {
            IReadOnlyList<TemplateBlockingSandboxItem> liveBlockers = TemplateBlockingDialogViewModel.CollectBlockingSandboxes(
                _lastState,
                _lastRunning,
                sourceTemplateId,
                _blockingCurrentUserSidProvider?.Invoke());
            if (liveBlockers.Count > 0)
            {
                string defaultCloneName = BuildDefaultCloneTemplateName(sourceTemplateName, picked);
                TemplateBlockingDialog.Open(
                    templateId: sourceTemplateId,
                    templateName: sourceTemplateName,
                    defaultCloneName: defaultCloneName,
                    blockingSandboxes: liveBlockers,
                    onResolvedAsync: resolution =>
                    {
                        _step2PinnedCloneTemplate = resolution.CloneTemplate;
                        _step2PinnedCloneName = resolution.CloneTemplate
                            ? (resolution.CloneTemplateName ?? defaultCloneName)
                            : string.Empty;
                        OnPropertyChanged(nameof(WizardStep2TargetSummaryText));
                        OnPropertyChanged(nameof(HasWizardStep2TargetSummary));
                        // Dispatch install via StartWizardInstallCommand instead of awaiting it inside
                        // TemplateBlockingDialog.ConfirmCommand so ConfirmCommand finishes immediately on close.
                        StartWizardInstallCommand.Execute(null);
                        return Task.CompletedTask;
                    });
                return;
            }
        }

        // Standard path: New install / clone / new template.
        _step2PinnedTargetCaptured = false;
        WizardInstallError = null;
        WizardCompletedNote = null;
        IsWizardInstallCompleted = false;
        IsWizardInstallInFlight = true;
        WizardStep = 3;
        WizardProgressSteps.Clear();

        WizardProgressSteps.Add(new WizardInstallStepItem(
            createNewTpl
                ? "Apps.WizardProgressStepCreate"
                : needsClone
                    ? "Apps.WizardProgressStepClone"
                    : "Apps.WizardProgressStepTemplate"));
        WizardProgressSteps.Add(new WizardInstallStepItem("Apps.WizardProgressStepInstall"));
        WizardProgressSteps.Add(new WizardInstallStepItem("Apps.WizardProgressStepFinalize"));
        WizardProgressSteps.Add(new WizardInstallStepItem("Apps.WizardProgressStepShortcuts"));

        string initialBucketKey = createNewTpl || needsClone
            ? PendingNewTemplateBucketKey
            : (sourceTemplateId ?? PendingNewTemplateBucketKey);

        RegisterPendingAppConfigs(
            initialBucketKey,
            picked,
            displayTemplateName,
            launchMode,
            configuredNetwork,
            behaviorMonitoring,
            createDesktopShortcut,
            createStartMenuShortcut);
        UpdateBackgroundInstallLabelFromPending();
        if (_lastState is not null)
        {
            ReconcileAppsFromState(_lastState, _lastRunning);
        }

        _wizardInstallCts?.Cancel();
        _wizardInstallCts?.Dispose();
        var cts = new CancellationTokenSource();
        _wizardInstallCts = cts;
        CancellationToken ct = cts.Token;

        string? resolvedTemplateId = sourceTemplateId;
        try
        {
            int stepIndex = 0;
            MarkWizardStepActive(stepIndex);

            if (createNewTpl)
            {
                if (string.IsNullOrWhiteSpace(selectedBaseImageId) || string.IsNullOrWhiteSpace(newTemplateName))
                {
                    throw new InvalidOperationException(Loc.Instance.CommonError);
                }

                IpcResponse createResp = await SendCreateTemplateAsync(newTemplateName, selectedBaseImageId, ct);
                if (!createResp.Success)
                {
                    throw new InvalidOperationException(createResp.ErrorMessage ?? Loc.Instance.CommonError);
                }

                _wizardActiveTemplateBuild = true;
                try
                {
                    resolvedTemplateId = await WaitForTemplateBuildCompletionAsync(createResp.Template?.Id, ct);
                }
                finally
                {
                    _wizardActiveTemplateBuild = false;
                }
            }
            else if (needsClone && !string.IsNullOrWhiteSpace(resolvedTemplateId))
            {
                IpcResponse cloneResp = await SendCloneTemplateAsync(resolvedTemplateId, effectiveCloneName, ct);
                if (!cloneResp.Success || cloneResp.Template is null)
                {
                    throw new InvalidOperationException(cloneResp.ErrorMessage ?? Loc.Instance.CommonError);
                }

                resolvedTemplateId = cloneResp.Template.Id;
            }

            if (string.IsNullOrWhiteSpace(resolvedTemplateId))
            {
                throw new InvalidOperationException(Loc.Instance.CommonError);
            }

            // Re-key pending registrations from synthetic bucket to the real templateId so installing tiles track live job progress.
            if (!string.Equals(initialBucketKey, resolvedTemplateId, StringComparison.OrdinalIgnoreCase))
            {
                MovePendingRegistrations(initialBucketKey, resolvedTemplateId);
            }

            MarkWizardStepDone(stepIndex++);
            MarkWizardStepActive(stepIndex);

            List<TemplateSoftwareOperationRequest> ops = BuildMissingInstallOperations(
                resolvedTemplateId,
                picked,
                includeQueuedActiveJob: false,
                fallbackSourceTemplateId: createNewTpl ? null : sourceTemplateId);

            if (ops.Count > 0)
            {
                IpcResponse jobResp = await _backend.SendAsync(
                    new IpcRequest(
                        Guid.NewGuid().ToString("N"),
                        IpcCommands.StartTemplateSoftwareJob,
                        StartTemplateSoftwareJob: new StartTemplateSoftwareJobRequest(
                            TemplateId: resolvedTemplateId,
                            Operations: ops,
                            AutoSeal: true,
                            OpenRdpAfter: false,
                            TemporaryAllowInternet: true)),
                    ct);
                if (!jobResp.Success)
                {
                    throw new InvalidOperationException(jobResp.ErrorMessage ?? Loc.Instance.CommonError);
                }

                if (jobResp.TemplateSoftwareJob is { } startedJob)
                {
                    _activeTemplateSoftwareJob = startedJob;
                }

                // Sync immediately so both AppsView installing tiles and TemplatesView row reflect the active install right away
                // (also pulls newly created/cloned templates into _lastState so they appear as appendable in Step 1).
                await _refreshStateAsync();
                if (jobResp.TemplateSoftwareJob is { } latestStartedJob)
                {
                    _activeTemplateSoftwareJob = latestStartedJob;
                }

                if (_lastState is not null)
                {
                    ReconcileAppsFromState(_lastState, _lastRunning);
                    RefreshWizardTemplatesFromState(_lastState);
                }

                _wizardActiveSoftwareJobTemplateId = resolvedTemplateId;
                try
                {
                    await WaitForSoftwareJobCompletionAsync(resolvedTemplateId, stepIndex, ct);
                }
                finally
                {
                    if (ReferenceEquals(_wizardInstallCts, cts))
                    {
                        _wizardActiveSoftwareJobTemplateId = null;
                    }
                }
            }

            MarkWizardStepDone(stepIndex++); // Install
            MarkWizardStepDone(stepIndex++); // Finalize

            MarkWizardStepActive(stepIndex);
            await _refreshStateAsync();

            List<PendingWizardAppRegistration> toRegister = ConsumePendingRegistrations(resolvedTemplateId);
            if (toRegister.Count == 0)
            {
                for (int i = 0; i < picked.Count; i++)
                {
                    toRegister.Add(new PendingWizardAppRegistration(
                        picked[i],
                        displayTemplateName,
                        launchMode,
                        configuredNetwork,
                        behaviorMonitoring,
                        createDesktopShortcut,
                        createStartMenuShortcut));
                }
            }

            await PersistRegistrationsAndShortcutsAsync(resolvedTemplateId, toRegister, ct);

            MarkWizardStepDone(stepIndex);
            await _refreshStateAsync();

            if (ReferenceEquals(_wizardInstallCts, cts))
            {
                IsBackgroundAppInstallActive = false;
                BackgroundAppInstallLabel = string.Empty;
                IsWizardInstallCompleted = true;
            }

            if (!IsAddAppWizardOpen || WizardStep != 3)
            {
                _ui.ShowInfoToast(
                    Loc.Instance.AppsWizardProgressDoneTitle,
                    _wizardCompletedFirstAppName ?? WizardCompletedNote ?? string.Empty);
            }
        }
        catch (OperationCanceledException)
        {
            if (ReferenceEquals(_wizardInstallCts, cts))
            {
                RemovePendingRegistrations(initialBucketKey);
                if (!string.IsNullOrWhiteSpace(resolvedTemplateId))
                {
                    RemovePendingRegistrations(resolvedTemplateId);
                }

                IsBackgroundAppInstallActive = false;
                BackgroundAppInstallLabel = string.Empty;
                WizardStep = 1;
                if (_lastState is not null)
                {
                    ReconcileAppsFromState(_lastState, _lastRunning);
                }
            }
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            if (ReferenceEquals(_wizardInstallCts, cts))
            {
                RemovePendingRegistrations(initialBucketKey);
                if (!string.IsNullOrWhiteSpace(resolvedTemplateId))
                {
                    RemovePendingRegistrations(resolvedTemplateId);
                }

                IsBackgroundAppInstallActive = false;
                BackgroundAppInstallLabel = string.Empty;
                WizardInstallError = ex.Message;
                if (_lastState is not null)
                {
                    ReconcileAppsFromState(_lastState, _lastRunning);
                }

                if (!IsAddAppWizardOpen || WizardStep != 3)
                {
                    _ui.ShowToast(Loc.Instance.CommonError, ex.Message, ToastSeverity.Error);
                }
            }
        }
        finally
        {
            if (ReferenceEquals(_wizardInstallCts, cts))
            {
                IsWizardInstallInFlight = false;
                _wizardInstallCts = null;
            }

            cts.Dispose();
        }
    }

    private async Task MonitorExistingSoftwareJobAsync(string templateId)
    {
        WizardInstallError = null;
        WizardCompletedNote = null;
        IsWizardInstallCompleted = false;
        IsWizardInstallInFlight = true;
        WizardStep = 3;
        WizardProgressSteps.Clear();
        WizardProgressSteps.Add(new WizardInstallStepItem("Apps.WizardProgressStepInstall"));
        WizardProgressSteps.Add(new WizardInstallStepItem("Apps.WizardProgressStepFinalize"));
        WizardProgressSteps.Add(new WizardInstallStepItem("Apps.WizardProgressStepShortcuts"));
        MarkWizardStepActive(0);

        _wizardInstallCts?.Cancel();
        _wizardInstallCts?.Dispose();
        var cts = new CancellationTokenSource();
        _wizardInstallCts = cts;
        CancellationToken ct = cts.Token;

        _wizardActiveSoftwareJobTemplateId = templateId;
        try
        {
            await WaitForSoftwareJobCompletionAsync(templateId, installStepIndex: 0, ct);
            MarkWizardStepDone(0);
            MarkWizardStepDone(1);
            MarkWizardStepActive(2);
            await _refreshStateAsync();

            List<PendingWizardAppRegistration> toRegister = ConsumePendingRegistrations(templateId);
            if (toRegister.Count > 0)
            {
                await PersistRegistrationsAndShortcutsAsync(templateId, toRegister, ct);
            }

            MarkWizardStepDone(2);
            await _refreshStateAsync();

            if (ReferenceEquals(_wizardInstallCts, cts))
            {
                IsBackgroundAppInstallActive = false;
                BackgroundAppInstallLabel = string.Empty;
                IsWizardInstallCompleted = true;
            }

            if (!IsAddAppWizardOpen || WizardStep != 3)
            {
                _ui.ShowInfoToast(
                    Loc.Instance.AppsWizardProgressDoneTitle,
                    _wizardCompletedFirstAppName ?? WizardCompletedNote ?? string.Empty);
            }
        }
        catch (OperationCanceledException)
        {
            if (ReferenceEquals(_wizardInstallCts, cts))
            {
                RemovePendingRegistrations(templateId);
                IsBackgroundAppInstallActive = false;
                BackgroundAppInstallLabel = string.Empty;
                WizardStep = 1;
                if (_lastState is not null)
                {
                    ReconcileAppsFromState(_lastState, _lastRunning);
                }
            }
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            if (ReferenceEquals(_wizardInstallCts, cts))
            {
                RemovePendingRegistrations(templateId);
                IsBackgroundAppInstallActive = false;
                BackgroundAppInstallLabel = string.Empty;
                WizardInstallError = ex.Message;
                if (_lastState is not null)
                {
                    ReconcileAppsFromState(_lastState, _lastRunning);
                }

                if (!IsAddAppWizardOpen || WizardStep != 3)
                {
                    _ui.ShowToast(Loc.Instance.CommonError, ex.Message, ToastSeverity.Error);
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

    private async Task PersistRegistrationsAndShortcutsAsync(
        string targetTemplateId,
        List<PendingWizardAppRegistration> registrations,
        CancellationToken ct)
    {
        _wizardCompletedFirstAppId = null;
        _wizardCompletedFirstAppName = null;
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

            if (_wizardCompletedFirstAppId is null)
            {
                _wizardCompletedFirstAppId = persistedAppId;
                _wizardCompletedFirstAppName = displayName;
            }
        }

        WizardCompletedNote = namesWithoutTile.Count == 0
            ? null
            : Loc.FormatApp("Apps.WizardNoTileFormat", string.Join(", ", namesWithoutTile));
        OnPropertyChanged(nameof(ShowWizardLaunchNowButton));
        OnPropertyChanged(nameof(WizardLaunchNowLabel));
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

    private void RegisterPendingAppConfigs(
        string bucketKey,
        IReadOnlyList<StorePackage> picked,
        string templateName,
        AppLaunchModePreference launchMode,
        NetworkProfileConfig? network,
        bool behaviorMonitoring,
        bool createDesktopShortcut,
        bool createStartMenuShortcut)
    {
        if (!_pendingAppRegistrations.TryGetValue(bucketKey, out List<PendingWizardAppRegistration>? bucket))
        {
            bucket = [];
            _pendingAppRegistrations[bucketKey] = bucket;
        }

        for (int i = 0; i < picked.Count; i++)
        {
            StorePackage package = picked[i];
            int existingIdx = bucket.FindIndex(
                r => string.Equals(r.Package.WingetId, package.WingetId, StringComparison.OrdinalIgnoreCase));
            var reg = new PendingWizardAppRegistration(
                package,
                templateName,
                launchMode,
                network,
                behaviorMonitoring,
                createDesktopShortcut,
                createStartMenuShortcut);
            if (existingIdx >= 0)
            {
                bucket[existingIdx] = reg;
            }
            else
            {
                bucket.Add(reg);
            }
        }
    }

    private void MovePendingRegistrations(string fromKey, string toKey)
    {
        if (!_pendingAppRegistrations.TryGetValue(fromKey, out List<PendingWizardAppRegistration>? source))
        {
            return;
        }

        _pendingAppRegistrations.Remove(fromKey);
        if (!_pendingAppRegistrations.TryGetValue(toKey, out List<PendingWizardAppRegistration>? dest))
        {
            _pendingAppRegistrations[toKey] = source;
            return;
        }

        for (int i = 0; i < source.Count; i++)
        {
            int idx = dest.FindIndex(r => string.Equals(r.Package.WingetId, source[i].Package.WingetId, StringComparison.OrdinalIgnoreCase));
            if (idx >= 0)
            {
                dest[idx] = source[i];
            }
            else
            {
                dest.Add(source[i]);
            }
        }
    }

    private List<PendingWizardAppRegistration> ConsumePendingRegistrations(string bucketKey)
    {
        if (_pendingAppRegistrations.TryGetValue(bucketKey, out List<PendingWizardAppRegistration>? bucket))
        {
            _pendingAppRegistrations.Remove(bucketKey);
            return bucket;
        }

        return [];
    }

    private void RemovePendingRegistrations(string bucketKey)
    {
        _pendingAppRegistrations.Remove(bucketKey);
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
        List<(string Id, string DisplayName, string TemplateId, string TemplateName, string AppKey, string? WingetId, string? IconKey, bool NeedsLightBackdrop, GuestAppLaunchTarget? LaunchTarget, bool IsPersisted, AppLaunchModePreference LaunchMode, string? BoundSbId, string? BoundSbName, AppReclickPreference ReclickMode, NetworkProfileConfig? Network, bool Monitoring, GpuSettings? Gpu, ClipboardMode? Clipboard, string? BorderHex, bool IsInstalling, string InstallStatusText)> desired,
        HashSet<string> emittedIds,
        HashSet<string> emittedCompositeKeys)
    {
        TemplateSoftwareJobState? activeJob = _activeTemplateSoftwareJob is { IsRunning: true } j ? j : null;
        var seenInstallingWingetKeys = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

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

                seenInstallingWingetKeys.Add($"{activeJob.TemplateId}|{item.WingetId}");
                string statusText = ResolveInstallingStatusText(activeJob, item);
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
                    statusText));
            }
        }

        // 2. Emit pending Apps Wizard registrations that haven't entered TemplateSoftwareJob yet (e.g., while creating/cloning a template).
        foreach (KeyValuePair<string, List<PendingWizardAppRegistration>> kvp in _pendingAppRegistrations)
        {
            string bucketTemplateId = string.Equals(kvp.Key, PendingNewTemplateBucketKey, StringComparison.OrdinalIgnoreCase)
                ? string.Empty
                : kvp.Key;
            List<PendingWizardAppRegistration> regs = kvp.Value;
            for (int i = 0; i < regs.Count; i++)
            {
                PendingWizardAppRegistration reg = regs[i];
                if (!string.IsNullOrEmpty(bucketTemplateId)
                    && seenInstallingWingetKeys.Contains($"{bucketTemplateId}|{reg.Package.WingetId}"))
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
                    Loc.Instance.AppsInstallingStatusPreparing));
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

        if (job.Phase is TemplateSoftwareJobPhase.RebootingGuest
            or TemplateSoftwareJobPhase.ScanningInventory
            or TemplateSoftwareJobPhase.FinalizingTemplate)
        {
            return Loc.Instance.AppsInstallingStatusFinishing;
        }

        return item.Status switch
        {
            TemplateSoftwareJobItemStatus.Queued => Loc.Instance.AppsInstallingStatusQueued,
            TemplateSoftwareJobItemStatus.Downloading => item.PercentComplete is > 0 and < 100
                ? Loc.FormatApp("Apps.InstallingStatusDownloadingPctFormat", item.PercentComplete)
                : Loc.Instance.AppsInstallingStatusDownloading,
            TemplateSoftwareJobItemStatus.Installing => Loc.Instance.AppsInstallingStatusInstalling,
            TemplateSoftwareJobItemStatus.Succeeded => Loc.Instance.AppsInstallingStatusFinishing,
            _ => Loc.Instance.AppsInstallingStatusPreparing,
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

    private async Task WaitForSoftwareJobCompletionAsync(string templateId, int installStepIndex, CancellationToken ct)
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
                bool phaseChanged = _activeTemplateSoftwareJob?.Phase != job.Phase;
                _activeTemplateSoftwareJob = job.IsRunning ? job : null;
                if (_lastState is not null)
                {
                    ReconcileAppsFromState(_lastState, _lastRunning);
                    if (phaseChanged)
                    {
                        RefreshWizardTemplatesFromState(_lastState);
                    }
                }

                if (job.Phase is TemplateSoftwareJobPhase.ScanningInventory or TemplateSoftwareJobPhase.FinalizingTemplate)
                {
                    MarkWizardStepDone(installStepIndex);
                    MarkWizardStepActive(installStepIndex + 1);
                }

                if (job.IsCompleted)
                {
                    if (job.Phase is TemplateSoftwareJobPhase.Failed
                        or TemplateSoftwareJobPhase.Canceled
                        or TemplateSoftwareJobPhase.CompletedWithErrors)
                    {
                        string? itemError = job.Items?.FirstOrDefault(
                            it => it.Status == TemplateSoftwareJobItemStatus.Failed && !string.IsNullOrWhiteSpace(it.Detail))?.Detail;
                        throw new InvalidOperationException(job.ErrorMessage ?? itemError ?? Loc.Instance.CommonError);
                    }

                    return;
                }
            }

            await Task.Delay(1000, ct);
        }

        throw new TimeoutException(Loc.Instance.AppsWizardErrInstallTimeout);
    }

    private void MarkWizardStepActive(int index)
    {
        if (index >= 0 && index < WizardProgressSteps.Count)
        {
            WizardProgressSteps[index].IsActive = true;
            WizardProgressSteps[index].IsCompleted = false;
        }
    }

    private void MarkWizardStepDone(int index)
    {
        if (index >= 0 && index < WizardProgressSteps.Count)
        {
            WizardProgressSteps[index].IsActive = false;
            WizardProgressSteps[index].IsCompleted = true;
        }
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

        TemplateBlockingDialog.RefreshLocalizedText();

        OnPropertyChanged(nameof(WizardStep1FooterHint));
        OnPropertyChanged(nameof(WizardStep2PrimaryLabel));
        OnPropertyChanged(nameof(WizardStep2TargetSummaryText));
        OnPropertyChanged(nameof(WizardLaunchNowLabel));
        OnPropertyChanged(nameof(WizardExistingTemplateDisabledTooltip));
    }
}
