using System.Collections.ObjectModel;
using System.Diagnostics;
using Avalonia;
using Avalonia.Threading;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using Sandvisor.App.Localization;
using Sandvisor.App.Rail;
using Sandvisor.App.Services;
using Sandvisor.Core.Diagnostics;
using Sandvisor.Core.Localization;
using Sandvisor.Core.Models;
using Sandvisor.Core.Shell;
using Sandvisor.Core.Updates;

namespace Sandvisor.App.ViewModels;

public sealed partial class MainViewModel
{
    public bool HasSidebarJumpTarget => IsHostEnvironmentDegraded
        || TryResolveActiveOperation(out _, out _, out _)
        || (IsServiceConnected
            && _lastState is not null
            && (!HasBaseImageInstalled
                || HasAllBaseImagesOutdated
                || HasAllTemplatesOutdated
                || !HasAnyCompatibleSealedTemplate));

    public bool HasNoSidebarJumpTarget => !HasSidebarJumpTarget;

    private int CountRunningUserSandboxes()
    {
        int count = 0;
        for (int i = 0; i < _lastRunning.Count; i++)
        {
            if (!_lastRunning[i].IsTemplateMaintenance)
            {
                count++;
            }
        }

        return count;
    }

    private bool TryResolveActiveOperation(
        out string title,
        out string subtitle,
        out NavigationSection target)
    {
        if (IsHostEnvironmentDegraded && IsHostRemediationInProgress)
        {
            title = Loc.Instance.StandbyEnvConfiguring;
            subtitle = Loc.Instance.EnvSetupTitle;
            target = NavigationSection.Home;
            return true;
        }

        if (IsHomeLaunching)
        {
            title = Loc.Instance.SidebarBusyLaunching;
            subtitle = Loc.Instance.NavHome;
            target = NavigationSection.Home;
            return true;
        }

        if (Apps.IsBackgroundAppInstallActive)
        {
            title = Loc.Instance.AppsWizardProgressTitle;
            subtitle = Apps.BackgroundAppInstallLabel;
            target = NavigationSection.Apps;
            return true;
        }

        if (Library.TryGetActiveStatus(out title, out subtitle, out target))
        {
            return true;
        }

        if (Sandboxes.TryGetActiveStatus(out title, out subtitle))
        {
            target = NavigationSection.Sandboxes;
            return true;
        }

        title = string.Empty;
        subtitle = string.Empty;
        target = NavigationSection.Home;
        return false;
    }

    public bool HasWarmStandbyFailure =>
        IsServiceConnected
        && HasAnyCompatibleBaseImage
        && HasAnyCompatibleSealedTemplate
        && !HasAllTemplatesOutdated
        && WarmStandbyStatus is { Enabled: true, Ready: false, IsPreparing: false }
        && !string.IsNullOrWhiteSpace(WarmStandbyStatus.LastError);

    public bool IsSidebarStatusBusy
    {
        get
        {
            if (IsHostEnvironmentDegraded && IsHostRemediationInProgress)
            {
                return true;
            }

            if (TryResolveActiveOperation(out _, out _, out _))
            {
                return true;
            }

            return IsServiceConnected
                && IsHostEnvironmentReady
                && HasAnyCompatibleBaseImage
                && HasAnyCompatibleSealedTemplate
                && !HasAllTemplatesOutdated
                && WarmStandbyStatus is { Enabled: true, Ready: false, IsPreparing: true };
        }
    }

    public bool IsStandbyDotBlue => IsSidebarStatusBusy;

    public bool IsStandbyDotWarn => !IsSidebarStatusBusy
        && IsServiceConnected
        && (IsHostEnvironmentDegraded
            || (_lastState is not null
                && (!HasBaseImageInstalled
                    || HasAllBaseImagesOutdated
                    || HasAllTemplatesOutdated
                    || !HasAnyCompatibleSealedTemplate))
            || HasWarmStandbyFailure);

    public bool IsStandbyDotOn => !IsSidebarStatusBusy && !IsStandbyDotWarn && IsServiceConnected && WarmStandbyStatus is { Enabled: true, Ready: true };

    public bool IsStandbyDotOff => !IsSidebarStatusBusy && !IsStandbyDotWarn && !IsStandbyDotOn;

    public bool IsTopBarStatusIconOnly =>
        IsServiceConnected
        && !IsSidebarStatusBusy
        && !IsStandbyDotWarn;

    public bool IsTopBarStatusIconDotOn => IsTopBarStatusIconOnly && IsStandbyDotOn;

    public bool IsTopBarStatusIconDotOff => IsTopBarStatusIconOnly && !IsStandbyDotOn;

    public bool IsTopBarStatusBusyPill => IsServiceConnected && IsSidebarStatusBusy;

    public bool IsTopBarStatusWarnPill => IsServiceConnected && !IsSidebarStatusBusy && IsStandbyDotWarn;

    public bool IsTopBarStatusOfflinePill => !IsServiceConnected;

    public string StatusPopoverQuickLaunchValue
    {
        get
        {
            if (!IsServiceConnected
                || IsHostEnvironmentDegraded
                || (_lastState is not null
                    && (!HasBaseImageInstalled
                        || HasAllBaseImagesOutdated
                        || HasAllTemplatesOutdated
                        || !HasAnyCompatibleSealedTemplate)))
            {
                return Loc.Instance.StatusPopoverUnavailable;
            }

            if (!WarmStandbyStatus.Enabled)
            {
                return Loc.Instance.StandbyDisabled;
            }

            if (TryResolveActiveOperation(out _, out _, out _))
            {
                return Loc.Instance.StatusPopoverPaused;
            }

            if (WarmStandbyStatus.Ready)
            {
                return Loc.Instance.StatusPopoverReady;
            }

            if (WarmStandbyStatus.IsPreparing)
            {
                return Loc.Instance.StandbyPreparing;
            }

            return !string.IsNullOrWhiteSpace(WarmStandbyStatus.LastError)
                ? Loc.Instance.StandbyFailedShort
                : Loc.Instance.StandbyStandingBy;
        }
    }

    public string StatusPopoverServiceValue
    {
        get
        {
            if (!IsServiceConnected)
            {
                return Loc.Instance.StandbyOffline;
            }

            int runningCount = CountRunningUserSandboxes();
            return runningCount > 0
                ? Loc.FormatApp("StatusPopover.ConnectedRunningFormat", runningCount)
                : Loc.Instance.SettingsServiceConnected;
        }
    }

    public bool HasStatusPopoverActiveTask => TryResolveActiveOperation(out _, out _, out _);

    public string StatusPopoverActiveTaskTitle => TryResolveActiveOperation(out string title, out _, out _)
        ? title
        : string.Empty;

    public bool HasStatusPopoverActiveTaskSubtitle =>
        IsHomeLaunching
        && IsHomeCopyProgressActive
        && (!string.IsNullOrWhiteSpace(HomeCopyProgressCompactSummaryText)
            || !string.IsNullOrWhiteSpace(HomeCopyProgressSummaryText));

    public string StatusPopoverActiveTaskSubtitle =>
        HasStatusPopoverActiveTaskSubtitle
            ? (!string.IsNullOrWhiteSpace(HomeCopyProgressCompactSummaryText)
                ? HomeCopyProgressCompactSummaryText
                : HomeCopyProgressSummaryText)
            : string.Empty;

    public string? StatusPopoverActiveTaskTooltip =>
        HasStatusPopoverActiveTaskSubtitle && !string.IsNullOrWhiteSpace(HomeCopyProgressSummaryText)
            ? HomeCopyProgressSummaryText
            : null;

    public bool HasStatusPopoverActiveProgress =>
        (IsHostEnvironmentDegraded && IsHostRemediationInProgress && _lastHostRemediationProgress is { IsRunning: true })
        || (IsHomeLaunching && IsHomeCopyProgressActive)
        || (!IsHomeLaunching && (Library.IsBuilding || Library.IsTemplateBuilding));

    public bool IsStatusPopoverActiveProgressIndeterminate =>
        !(IsHostEnvironmentDegraded && IsHostRemediationInProgress && _lastHostRemediationProgress is { IsRunning: true })
        && IsHomeLaunching && IsHomeCopyProgressActive && IsHomeCopyIndeterminate;

    public double StatusPopoverActiveProgressPercent =>
        IsHostEnvironmentDegraded && IsHostRemediationInProgress && _lastHostRemediationProgress is { IsRunning: true }
            ? Math.Clamp(_lastHostRemediationProgress.PercentComplete, 0, 100)
            : IsHomeLaunching
                ? (IsHomeCopyProgressActive ? HomeCopyProgressPercent : 0)
                : Library.IsBuilding
                    ? Library.BuildProgressPercent
                    : Library.IsTemplateBuilding
                        ? Library.TemplateBuildProgressPercent
                        : 0;

    public string StatusPopoverActiveProgressText => IsStatusPopoverActiveProgressIndeterminate
        ? string.Empty
        : $"{(int)Math.Round(StatusPopoverActiveProgressPercent)}%";

    public bool CanCancelStatusPopoverTask => IsHomeLaunching && HasCancellableLaunchOperation;

    public bool HasStatusPopoverWarningCard => !HasStatusPopoverActiveTask && (IsStandbyDotWarn || !IsServiceConnected);

    public string StatusPopoverWarningMessage => StandbyTooltipText;

    public bool HasStatusPopoverWarningJump => HasSidebarJumpTarget && !HasStatusPopoverActiveTask;

    public string StandbyStatusText
    {
        get
        {
            if (!IsServiceConnected)
            {
                return Loc.Instance.StandbyOffline;
            }

            if (IsHostEnvironmentDegraded)
            {
                if (IsHostRemediationInProgress)
                {
                    return Loc.Instance.StandbyEnvConfiguring;
                }

                return IsHostRebootPending
                    ? Loc.Instance.StandbyEnvRebootPending
                    : Loc.Instance.StandbyEnvNotReady;
            }

            if (TryResolveActiveOperation(out string activeTitle, out _, out _))
            {
                return activeTitle;
            }

            if (_lastState is not null && !HasBaseImageInstalled)
            {
                return Loc.Instance.StandbyNoBaseImage;
            }

            if (HasAllBaseImagesOutdated)
            {
                return Loc.Instance.StandbyBaseImageOutdated;
            }

            if (HasAllTemplatesOutdated)
            {
                return Loc.Instance.StandbyTemplatesOutdated;
            }

            if (_lastState is not null && !HasAnyCompatibleSealedTemplate)
            {
                return UnavailableTemplateReason == TemplateLockReason.None
                    ? Loc.Instance.StandbyNoTemplates
                    : Loc.Instance.HomeTemplateNotLockedOverlayTitle;
            }

            if (!WarmStandbyStatus.Enabled)
            {
                return Loc.Instance.StandbyDisabled;
            }

            if (WarmStandbyStatus.Ready)
            {
                return Loc.Instance.StandbyReady;
            }

            if (WarmStandbyStatus.IsPreparing)
            {
                return Loc.Instance.StandbyPreparing;
            }

            return !string.IsNullOrWhiteSpace(WarmStandbyStatus.LastError)
                ? Loc.Instance.StandbyFailed
                : Loc.Instance.StandbyStandingBy;
        }
    }

    public string StandbyTooltipText
    {
        get
        {
            if (!IsServiceConnected)
            {
                return Loc.Instance.StandbyOfflineTooltip;
            }

            if (IsHostEnvironmentDegraded)
            {
                if (IsHostRemediationInProgress)
                {
                    return Loc.Instance.StandbyEnvConfiguringTooltip;
                }

                return IsHostRebootPending
                    ? Loc.Instance.StandbyEnvRebootPendingTooltip
                    : Loc.Instance.StandbyEnvNotReadyTooltip;
            }

            if (TryResolveActiveOperation(out string activeTitle, out string activeSub, out _))
            {
                return string.IsNullOrWhiteSpace(activeSub) ? activeTitle : $"{activeTitle} ({activeSub})";
            }

            if (_lastState is not null && !HasBaseImageInstalled)
            {
                return Loc.Instance.StandbyNoBaseImage;
            }

            if (HasAllBaseImagesOutdated)
            {
                return Loc.Instance.StandbyBaseImageOutdatedTooltip;
            }

            if (HasAllTemplatesOutdated)
            {
                return Loc.Instance.StandbyTemplatesOutdatedTooltip;
            }

            if (_lastState is not null && !HasAnyCompatibleSealedTemplate)
            {
                return UnavailableTemplateReason == TemplateLockReason.None
                    ? Loc.Instance.HomeNoTemplateOverlayDesc
                    : Loc.Instance.HomeTemplateNotLockedOverlayDesc;
            }

            if (HasWarmStandbyFailure)
            {
                return Loc.Instance.StandbyFailedTooltip;
            }

            int runningCount = CountRunningUserSandboxes();
            string baseTooltip = !WarmStandbyStatus.Enabled
                ? Loc.Instance.StandbyDisabledTooltip
                : WarmStandbyStatus.Ready
                    ? Loc.Instance.StandbyReadyTooltip
                    : WarmStandbyStatus.IsPreparing
                        ? Loc.Instance.StandbyWarmingTooltip
                        : Loc.Instance.StandbyIdleTooltip;

            return runningCount > 0
                ? $"{baseTooltip} ({Loc.FormatApp("Standby.RunningCountFormat", runningCount)})"
                : baseTooltip;
        }
    }

    [RelayCommand]
    private void NavigateFromHomeOutdatedOverlay()
    {
        if (IsHostEnvironmentDegraded)
        {
            OpenEnvironmentSetup();
            return;
        }

        if (IsOnlyTemplateUpdating)
        {
            OpenSoftwareInstallProgress();
            return;
        }

        CurrentSection = HasAllBaseImagesOutdated || (_lastState is not null && !HasBaseImageInstalled)
            ? NavigationSection.BaseImages
            : NavigationSection.Templates;
    }

    private void OpenSoftwareInstallProgress()
    {
        if (Apps.IsBackgroundAppInstallActive)
        {
            CurrentSection = NavigationSection.Apps;
            Apps.OpenActiveInstallProgress();
            return;
        }

        CurrentSection = NavigationSection.Templates;
        if (!string.IsNullOrWhiteSpace(Library.ActiveSoftwareJobTemplateId))
        {
            OpenTemplateSoftwareModal(Library.ActiveSoftwareJobTemplateId, preferInventoryTab: false);
        }
    }

    [RelayCommand]
    private void OpenEnvironmentSetup()
    {
        IsStatusPopoverOpen = false;
        _onboardingDismissedThisSession = false;
        bool isEnvOnly = (_lastState?.Settings.OnboardingCompleted == true) || HasAnyCompatibleSealedTemplate;
        Onboarding.EnterEnvironmentSetup(
            isEnvironmentOnlyMode: isEnvOnly,
            report: _lastHostPrerequisites,
            remediationProgress: _lastHostRemediationProgress,
            isRemediationInProgress: IsHostRemediationInProgress);
        IsOnboardingActive = true;
    }

    private void DismissEnvironmentStepForSession()
    {
        _onboardingDismissedThisSession = true;
        IsOnboardingActive = false;
        CurrentSection = NavigationSection.Home;
    }

    [RelayCommand]
    private void ToggleStatusPopover()
    {
        bool next = !IsStatusPopoverOpen;
        if (next)
        {
            Apps.CloseHiddenAppsPopoverCommand.Execute(null);
        }

        IsStatusPopoverOpen = next;
    }

    [RelayCommand]
    private void CloseStatusPopover()
    {
        IsStatusPopoverOpen = false;
    }

    [RelayCommand]
    private void OpenActivityFromStatusPopover()
    {
        IsStatusPopoverOpen = false;
        CurrentSection = NavigationSection.Activity;
    }

    [RelayCommand]
    private void JumpToActiveSidebarOperation()
    {
        IsStatusPopoverOpen = false;

        if (IsHostEnvironmentDegraded)
        {
            OpenEnvironmentSetup();
            return;
        }

        if (TryResolveActiveOperation(out _, out _, out NavigationSection target))
        {
            if (target == NavigationSection.Home && IsHomeLaunching)
            {
                IsHomeLaunchBackgrounded = false;
            }

            if (target == NavigationSection.Apps
                || (target == NavigationSection.Templates && Library.HasActiveSoftwareJob))
            {
                OpenSoftwareInstallProgress();
                return;
            }

            CurrentSection = target;
            return;
        }

        if (IsServiceConnected && _lastState is not null)
        {
            if (!HasBaseImageInstalled || HasAllBaseImagesOutdated)
            {
                CurrentSection = NavigationSection.BaseImages;
            }
            else if (HasAllTemplatesOutdated || !HasAnyCompatibleSealedTemplate)
            {
                CurrentSection = NavigationSection.Templates;
            }
        }
    }

    [ObservableProperty]
    public partial bool IsBusy { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(ShowAdminViewButton))]
    public partial bool HasAdminAccess { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(ShowAdminViewButton))]
    public partial bool HasOtherUsersResources { get; set; }

    public bool ShowAdminViewButton => !HasAdminAccess && HasOtherUsersResources;

    partial void OnHasAdminAccessChanged(bool value)
    {
        Sandboxes.ShowAdminViewButton = ShowAdminViewButton;
        Activity.ClearServiceEntriesOnAccessChange();
    }

    partial void OnHasOtherUsersResourcesChanged(bool value)
    {
        Sandboxes.ShowAdminViewButton = ShowAdminViewButton;
    }

    public bool HasActiveBackgroundWork
    {
        get
        {
            if (_lastRunning.Count > 0
                || IsHomeLaunching
                || IsHostRemediationInProgress
                || Onboarding.IsRemediatingEnvironment
                || Onboarding.IsUpdateInProgress
                || Library.IsBuilding
                || Library.IsTemplateBuilding
                || Library.HasActiveSoftwareJob
                || Apps.IsBackgroundAppInstallActive
                || Apps.IsManualPreparing
                || Onboarding.IsBuilding
                || Onboarding.IsCreatingTemplate)
            {
                return true;
            }

            for (int i = 0; i < Sandboxes.Sandboxes.Count; i++)
            {
                if (Sandboxes.Sandboxes[i].IsBusy)
                {
                    return true;
                }
            }

            return false;
        }
    }

    private void OnAppsViewModelActivityChanged(object? sender, System.ComponentModel.PropertyChangedEventArgs e)
    {
        if (e.PropertyName == nameof(AppsViewModel.IsHiddenAppsPopoverOpen))
        {
            if (Apps.IsHiddenAppsPopoverOpen)
            {
                IsStatusPopoverOpen = false;
            }

            return;
        }

        if (e.PropertyName is nameof(AppsViewModel.IsBackgroundAppInstallActive)
            or nameof(AppsViewModel.IsManualPreparing)
            or nameof(AppsViewModel.BackgroundAppInstallLabel))
        {
            OnChildActivityStatusChanged();
        }
    }

    private void OnChildActivityStatusChanged()
    {
        RunOnUiThread(() =>
        {
            for (int i = 0; i < HomeSandboxes.Count; i++)
            {
                HomeSandboxes[i].BusyAction = Sandboxes.GetBusyAction(HomeSandboxes[i].SandboxId);
            }

            Apps.RefreshTemplateEditorStates();
            NotifySidebarStatusChanged();
        });
    }

    private sealed record SidebarStatusSnapshot(
        string Language,
        bool HasActiveBackgroundWork,
        bool IsHostEnvironmentDegraded,
        bool HasAnyCompatibleBaseImage,
        bool HasOutdatedBaseImages,
        bool HasAllBaseImagesOutdated,
        bool HasAllTemplatesOutdated,
        bool HasAnyCompatibleSealedTemplate,
        bool IsHomeComposerLockedOutdated,
        bool IsHomeComposerLocked,
        bool ShowHomeOutdatedComposerOverlay,
        bool IsHomeComposerEnabled,
        double HomeComposerOpacity,
        bool ShowHomeOverlayOutdatedIcon,
        bool ShowHomeOverlayNoBaseImageIcon,
        bool ShowHomeOverlayBuildingIcon,
        bool ShowHomeOverlayNoTemplateIcon,
        string HomeOutdatedOverlayTitle,
        string HomeOutdatedOverlaySubtitle,
        string HomeOutdatedOverlayActionText,
        bool HasWarmStandbyFailure,
        bool IsSidebarStatusBusy,
        bool HasSidebarJumpTarget,
        bool HasNoSidebarJumpTarget,
        bool IsStandbyDotOn,
        bool IsStandbyDotBlue,
        bool IsStandbyDotWarn,
        bool IsStandbyDotOff,
        bool IsTopBarStatusIconOnly,
        bool IsTopBarStatusBusyPill,
        bool IsTopBarStatusWarnPill,
        bool IsTopBarStatusOfflinePill,
        bool IsTopBarStatusIconDotOn,
        bool IsTopBarStatusIconDotOff,
        string StandbyStatusText,
        string StandbyTooltipText,
        string StatusPopoverQuickLaunchValue,
        string StatusPopoverServiceValue,
        bool HasStatusPopoverActiveTask,
        string StatusPopoverActiveTaskTitle,
        bool HasStatusPopoverActiveTaskSubtitle,
        string StatusPopoverActiveTaskSubtitle,
        string? StatusPopoverActiveTaskTooltip,
        bool HasStatusPopoverActiveProgress,
        bool IsStatusPopoverActiveProgressIndeterminate,
        double StatusPopoverActiveProgressPercent,
        string StatusPopoverActiveProgressText,
        bool CanCancelStatusPopoverTask,
        bool HasStatusPopoverWarningCard,
        string StatusPopoverWarningMessage,
        bool HasStatusPopoverWarningJump);

    private sealed record UpdateStatusSnapshot(
        string Language,
        UpdateStateSnapshot UpdateState,
        bool IsServiceConnected,
        bool HasTierBImpact,
        bool IsBlockedByActiveWork,
        int RunningUserSandboxCount,
        bool HasOtherUsersRunningSandboxes,
        bool HasActiveTemplateMaintenance);

    private SidebarStatusSnapshot? _lastSidebarStatusSnapshot;
    private UpdateStatusSnapshot? _lastUpdateStatusSnapshot;

    private SidebarStatusSnapshot CaptureSidebarStatusSnapshot() => new(
        Language: SandvisorLocalizer.EffectiveLanguage,
        HasActiveBackgroundWork: HasActiveBackgroundWork,
        IsHostEnvironmentDegraded: IsHostEnvironmentDegraded,
        HasAnyCompatibleBaseImage: HasAnyCompatibleBaseImage,
        HasOutdatedBaseImages: HasOutdatedBaseImages,
        HasAllBaseImagesOutdated: HasAllBaseImagesOutdated,
        HasAllTemplatesOutdated: HasAllTemplatesOutdated,
        HasAnyCompatibleSealedTemplate: HasAnyCompatibleSealedTemplate,
        IsHomeComposerLockedOutdated: IsHomeComposerLockedOutdated,
        IsHomeComposerLocked: IsHomeComposerLocked,
        ShowHomeOutdatedComposerOverlay: ShowHomeOutdatedComposerOverlay,
        IsHomeComposerEnabled: IsHomeComposerEnabled,
        HomeComposerOpacity: HomeComposerOpacity,
        ShowHomeOverlayOutdatedIcon: ShowHomeOverlayOutdatedIcon,
        ShowHomeOverlayNoBaseImageIcon: ShowHomeOverlayNoBaseImageIcon,
        ShowHomeOverlayBuildingIcon: ShowHomeOverlayBuildingIcon,
        ShowHomeOverlayNoTemplateIcon: ShowHomeOverlayNoTemplateIcon,
        HomeOutdatedOverlayTitle: HomeOutdatedOverlayTitle,
        HomeOutdatedOverlaySubtitle: HomeOutdatedOverlaySubtitle,
        HomeOutdatedOverlayActionText: HomeOutdatedOverlayActionText,
        HasWarmStandbyFailure: HasWarmStandbyFailure,
        IsSidebarStatusBusy: IsSidebarStatusBusy,
        HasSidebarJumpTarget: HasSidebarJumpTarget,
        HasNoSidebarJumpTarget: HasNoSidebarJumpTarget,
        IsStandbyDotOn: IsStandbyDotOn,
        IsStandbyDotBlue: IsStandbyDotBlue,
        IsStandbyDotWarn: IsStandbyDotWarn,
        IsStandbyDotOff: IsStandbyDotOff,
        IsTopBarStatusIconOnly: IsTopBarStatusIconOnly,
        IsTopBarStatusBusyPill: IsTopBarStatusBusyPill,
        IsTopBarStatusWarnPill: IsTopBarStatusWarnPill,
        IsTopBarStatusOfflinePill: IsTopBarStatusOfflinePill,
        IsTopBarStatusIconDotOn: IsTopBarStatusIconDotOn,
        IsTopBarStatusIconDotOff: IsTopBarStatusIconDotOff,
        StandbyStatusText: StandbyStatusText,
        StandbyTooltipText: StandbyTooltipText,
        StatusPopoverQuickLaunchValue: StatusPopoverQuickLaunchValue,
        StatusPopoverServiceValue: StatusPopoverServiceValue,
        HasStatusPopoverActiveTask: HasStatusPopoverActiveTask,
        StatusPopoverActiveTaskTitle: StatusPopoverActiveTaskTitle,
        HasStatusPopoverActiveTaskSubtitle: HasStatusPopoverActiveTaskSubtitle,
        StatusPopoverActiveTaskSubtitle: StatusPopoverActiveTaskSubtitle,
        StatusPopoverActiveTaskTooltip: StatusPopoverActiveTaskTooltip,
        HasStatusPopoverActiveProgress: HasStatusPopoverActiveProgress,
        IsStatusPopoverActiveProgressIndeterminate: IsStatusPopoverActiveProgressIndeterminate,
        StatusPopoverActiveProgressPercent: StatusPopoverActiveProgressPercent,
        StatusPopoverActiveProgressText: StatusPopoverActiveProgressText,
        CanCancelStatusPopoverTask: CanCancelStatusPopoverTask,
        HasStatusPopoverWarningCard: HasStatusPopoverWarningCard,
        StatusPopoverWarningMessage: StatusPopoverWarningMessage,
        HasStatusPopoverWarningJump: HasStatusPopoverWarningJump);

    private void NotifySidebarStatusChanged(bool forceNotify = false)
    {
        Sandboxes.IsOnlyTemplateUpdating = IsOnlyTemplateUpdating;
        SidebarStatusSnapshot nextSidebar = CaptureSidebarStatusSnapshot();
        SidebarStatusSnapshot? prevSidebar = _lastSidebarStatusSnapshot;
        bool sidebarChanged = forceNotify || prevSidebar is null || nextSidebar != prevSidebar;
        if (sidebarChanged)
        {
            _lastSidebarStatusSnapshot = nextSidebar;
            if (forceNotify || prevSidebar is null || prevSidebar.HasActiveBackgroundWork != nextSidebar.HasActiveBackgroundWork)
            {
                BackgroundWorkStateChanged?.Invoke();
            }

            void NotifyIfChanged<T>(T previousValue, T currentValue, string propertyName)
            {
                if (forceNotify || prevSidebar is null || !EqualityComparer<T>.Default.Equals(previousValue, currentValue))
                {
                    OnPropertyChanged(propertyName);
                }
            }

            SidebarStatusSnapshot prev = prevSidebar ?? nextSidebar;
            NotifyIfChanged(prev.IsHostEnvironmentDegraded, nextSidebar.IsHostEnvironmentDegraded, nameof(IsHostEnvironmentDegraded));
            NotifyIfChanged(prev.HasAnyCompatibleBaseImage, nextSidebar.HasAnyCompatibleBaseImage, nameof(HasAnyCompatibleBaseImage));
            NotifyIfChanged(prev.HasOutdatedBaseImages, nextSidebar.HasOutdatedBaseImages, nameof(HasOutdatedBaseImages));
            NotifyIfChanged(prev.HasAllBaseImagesOutdated, nextSidebar.HasAllBaseImagesOutdated, nameof(HasAllBaseImagesOutdated));
            NotifyIfChanged(prev.HasAllTemplatesOutdated, nextSidebar.HasAllTemplatesOutdated, nameof(HasAllTemplatesOutdated));
            NotifyIfChanged(prev.HasAnyCompatibleSealedTemplate, nextSidebar.HasAnyCompatibleSealedTemplate, nameof(HasAnyCompatibleSealedTemplate));
            NotifyIfChanged(prev.IsHomeComposerLockedOutdated, nextSidebar.IsHomeComposerLockedOutdated, nameof(IsHomeComposerLockedOutdated));
            NotifyIfChanged(prev.IsHomeComposerLocked, nextSidebar.IsHomeComposerLocked, nameof(IsHomeComposerLocked));
            NotifyIfChanged(prev.ShowHomeOutdatedComposerOverlay, nextSidebar.ShowHomeOutdatedComposerOverlay, nameof(ShowHomeOutdatedComposerOverlay));
            NotifyIfChanged(prev.IsHomeComposerEnabled, nextSidebar.IsHomeComposerEnabled, nameof(IsHomeComposerEnabled));
            NotifyIfChanged(prev.HomeComposerOpacity, nextSidebar.HomeComposerOpacity, nameof(HomeComposerOpacity));
            NotifyIfChanged(prev.ShowHomeOverlayOutdatedIcon, nextSidebar.ShowHomeOverlayOutdatedIcon, nameof(ShowHomeOverlayOutdatedIcon));
            NotifyIfChanged(prev.ShowHomeOverlayNoBaseImageIcon, nextSidebar.ShowHomeOverlayNoBaseImageIcon, nameof(ShowHomeOverlayNoBaseImageIcon));
            NotifyIfChanged(prev.ShowHomeOverlayBuildingIcon, nextSidebar.ShowHomeOverlayBuildingIcon, nameof(ShowHomeOverlayBuildingIcon));
            NotifyIfChanged(prev.ShowHomeOverlayNoTemplateIcon, nextSidebar.ShowHomeOverlayNoTemplateIcon, nameof(ShowHomeOverlayNoTemplateIcon));
            NotifyIfChanged(prev.HomeOutdatedOverlayTitle, nextSidebar.HomeOutdatedOverlayTitle, nameof(HomeOutdatedOverlayTitle));
            NotifyIfChanged(prev.HomeOutdatedOverlaySubtitle, nextSidebar.HomeOutdatedOverlaySubtitle, nameof(HomeOutdatedOverlaySubtitle));
            NotifyIfChanged(prev.HomeOutdatedOverlayActionText, nextSidebar.HomeOutdatedOverlayActionText, nameof(HomeOutdatedOverlayActionText));
            NotifyIfChanged(prev.HasWarmStandbyFailure, nextSidebar.HasWarmStandbyFailure, nameof(HasWarmStandbyFailure));
            NotifyIfChanged(prev.IsSidebarStatusBusy, nextSidebar.IsSidebarStatusBusy, nameof(IsSidebarStatusBusy));
            NotifyIfChanged(prev.HasSidebarJumpTarget, nextSidebar.HasSidebarJumpTarget, nameof(HasSidebarJumpTarget));
            NotifyIfChanged(prev.HasNoSidebarJumpTarget, nextSidebar.HasNoSidebarJumpTarget, nameof(HasNoSidebarJumpTarget));
            NotifyIfChanged(prev.IsStandbyDotOn, nextSidebar.IsStandbyDotOn, nameof(IsStandbyDotOn));
            NotifyIfChanged(prev.IsStandbyDotBlue, nextSidebar.IsStandbyDotBlue, nameof(IsStandbyDotBlue));
            NotifyIfChanged(prev.IsStandbyDotWarn, nextSidebar.IsStandbyDotWarn, nameof(IsStandbyDotWarn));
            NotifyIfChanged(prev.IsStandbyDotOff, nextSidebar.IsStandbyDotOff, nameof(IsStandbyDotOff));
            NotifyIfChanged(prev.IsTopBarStatusIconOnly, nextSidebar.IsTopBarStatusIconOnly, nameof(IsTopBarStatusIconOnly));
            NotifyIfChanged(prev.IsTopBarStatusBusyPill, nextSidebar.IsTopBarStatusBusyPill, nameof(IsTopBarStatusBusyPill));
            NotifyIfChanged(prev.IsTopBarStatusWarnPill, nextSidebar.IsTopBarStatusWarnPill, nameof(IsTopBarStatusWarnPill));
            NotifyIfChanged(prev.IsTopBarStatusOfflinePill, nextSidebar.IsTopBarStatusOfflinePill, nameof(IsTopBarStatusOfflinePill));
            NotifyIfChanged(prev.IsTopBarStatusIconDotOn, nextSidebar.IsTopBarStatusIconDotOn, nameof(IsTopBarStatusIconDotOn));
            NotifyIfChanged(prev.IsTopBarStatusIconDotOff, nextSidebar.IsTopBarStatusIconDotOff, nameof(IsTopBarStatusIconDotOff));
            NotifyIfChanged(prev.StandbyStatusText, nextSidebar.StandbyStatusText, nameof(StandbyStatusText));
            NotifyIfChanged(prev.StandbyTooltipText, nextSidebar.StandbyTooltipText, nameof(StandbyTooltipText));
            NotifyIfChanged(prev.StatusPopoverQuickLaunchValue, nextSidebar.StatusPopoverQuickLaunchValue, nameof(StatusPopoverQuickLaunchValue));
            NotifyIfChanged(prev.StatusPopoverServiceValue, nextSidebar.StatusPopoverServiceValue, nameof(StatusPopoverServiceValue));
            NotifyIfChanged(prev.HasStatusPopoverActiveTask, nextSidebar.HasStatusPopoverActiveTask, nameof(HasStatusPopoverActiveTask));
            NotifyIfChanged(prev.StatusPopoverActiveTaskTitle, nextSidebar.StatusPopoverActiveTaskTitle, nameof(StatusPopoverActiveTaskTitle));
            NotifyIfChanged(prev.HasStatusPopoverActiveTaskSubtitle, nextSidebar.HasStatusPopoverActiveTaskSubtitle, nameof(HasStatusPopoverActiveTaskSubtitle));
            NotifyIfChanged(prev.StatusPopoverActiveTaskSubtitle, nextSidebar.StatusPopoverActiveTaskSubtitle, nameof(StatusPopoverActiveTaskSubtitle));
            NotifyIfChanged(prev.StatusPopoverActiveTaskTooltip, nextSidebar.StatusPopoverActiveTaskTooltip, nameof(StatusPopoverActiveTaskTooltip));
            NotifyIfChanged(prev.HasStatusPopoverActiveProgress, nextSidebar.HasStatusPopoverActiveProgress, nameof(HasStatusPopoverActiveProgress));
            NotifyIfChanged(prev.IsStatusPopoverActiveProgressIndeterminate, nextSidebar.IsStatusPopoverActiveProgressIndeterminate, nameof(IsStatusPopoverActiveProgressIndeterminate));
            NotifyIfChanged(prev.StatusPopoverActiveProgressPercent, nextSidebar.StatusPopoverActiveProgressPercent, nameof(StatusPopoverActiveProgressPercent));
            NotifyIfChanged(prev.StatusPopoverActiveProgressText, nextSidebar.StatusPopoverActiveProgressText, nameof(StatusPopoverActiveProgressText));
            NotifyIfChanged(prev.CanCancelStatusPopoverTask, nextSidebar.CanCancelStatusPopoverTask, nameof(CanCancelStatusPopoverTask));
            NotifyIfChanged(prev.HasStatusPopoverWarningCard, nextSidebar.HasStatusPopoverWarningCard, nameof(HasStatusPopoverWarningCard));
            NotifyIfChanged(prev.StatusPopoverWarningMessage, nextSidebar.StatusPopoverWarningMessage, nameof(StatusPopoverWarningMessage));
            NotifyIfChanged(prev.HasStatusPopoverWarningJump, nextSidebar.HasStatusPopoverWarningJump, nameof(HasStatusPopoverWarningJump));
        }

        var nextUpdate = new UpdateStatusSnapshot(
            SandvisorLocalizer.EffectiveLanguage,
            _updateState,
            IsServiceConnected,
            HasUpdateTierBImpact,
            IsUpdateBlockedByActiveWork(),
            CountRunningUserSandboxes(),
            _hasOtherUsersRunningSandboxes,
            _hasActiveTemplateMaintenance);
        if (forceNotify || _lastUpdateStatusSnapshot is null || nextUpdate != _lastUpdateStatusSnapshot)
        {
            _lastUpdateStatusSnapshot = nextUpdate;
            Settings.ApplyUpdateSnapshot(_updateState, HasUpdateTierBImpact);
            SyncUpdateModalState();
            NotifyUpdatePropertiesChanged();
        }
        else if (IsUpdateModalOpen)
        {
            // Keep running sandbox names/lifecycle synced even when count stays identical.
            SyncUpdateModalState();
        }
    }
}
