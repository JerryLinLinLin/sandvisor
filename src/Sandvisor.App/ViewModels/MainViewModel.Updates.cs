using System.Diagnostics;
using System.Globalization;
using System.Text;
using CommunityToolkit.Mvvm.Input;
using Sandvisor.App.Localization;
using Sandvisor.App.Services;
using Sandvisor.App.Tray;
using Sandvisor.Core.Localization;
using Sandvisor.Core.Models;
using Sandvisor.Core.Updates;

namespace Sandvisor.App.ViewModels;

public sealed partial class MainViewModel
{
    private IUpdateClientService? _updateService;
    private bool _ownsUpdateService;
    private UpdateStateSnapshot _updateState = new(
        Phase: UpdatePhase.Idle,
        Channel: UpdateChannel.Stable,
        AutoCheckEnabled: true,
        AutoDownloadEnabled: true,
        CurrentVersion: SettingsViewModel.ResolveCurrentVersionNumber());
    private bool _hasOtherUsersRunningSandboxes;
    private bool _hasActiveTemplateMaintenance;
    private bool _hasRestartingTemplateMaintenance;
    private bool _shownPostUpdateToast;

    internal UpdateStateSnapshot UpdateState => _updateState;

    private void InitializeUpdateService(IUpdateClientService? injectedUpdateService, bool ownsUpdateService)
    {
        if (injectedUpdateService is not null)
        {
            _updateService = injectedUpdateService;
            _ownsUpdateService = ownsUpdateService;
        }
        else
        {
            var coordinator = new UpdateCoordinator(
                currentVersion: SettingsViewModel.ResolveCurrentVersionNumber(),
                stagePackageAsync: StageUpdatePackageDirectAsync,
                isServiceConnected: () => _backend.IsServiceConnected,
                enableAutoScheduling: false,
                diagnosticSink: AppDiagnostics.Sink);
            _updateService = new LocalUpdateClientService(coordinator, ownsCoordinator: true);
            _ownsUpdateService = true;
        }

        _updateService.StateChanged += OnUpdateServiceStateChanged;
        ApplyUpdateSnapshot(_updateService.CurrentSnapshot);
    }

    private void DisposeUpdateService()
    {
        if (_updateService is not null)
        {
            _updateService.StateChanged -= OnUpdateServiceStateChanged;
            if (_ownsUpdateService)
            {
                _updateService.Dispose();
            }

            _updateService = null;
        }
    }

    internal async Task SyncInitialUpdateStatusAsync(CancellationToken cancellationToken = default)
    {
        if (_updateService is null || _disposed)
        {
            return;
        }

        try
        {
            UpdateStateSnapshot snap = await _updateService.RefreshStatusAsync(cancellationToken);
            RunOnUiThread(() => ApplyUpdateSnapshot(snap));
        }
        catch (OperationCanceledException)
        {
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            AppDiagnostics.Debug("Updater", $"Initial update status sync failed: {ex.Message}");
        }
    }

    private void OnUpdateServiceStateChanged(UpdateStateSnapshot snapshot)
    {
        if (_disposed)
        {
            return;
        }

        RunOnUiThread(() => ApplyUpdateSnapshot(snapshot));
    }

    private void ApplyUpdateSnapshot(UpdateStateSnapshot snapshot)
    {
        _updateState = snapshot;
        if (!string.IsNullOrWhiteSpace(snapshot.JustUpdatedFromVersion))
        {
            _wasJustUpdatedThisSession = true;
        }

        Settings.ApplyUpdateSnapshot(snapshot, HasUpdateTierBImpact);
        Onboarding.ApplyUpdateSnapshot(snapshot);
        NotifyUpdatePropertiesChanged();

        if (!_shownPostUpdateToast && !string.IsNullOrWhiteSpace(snapshot.JustUpdatedFromVersion))
        {
            _shownPostUpdateToast = true;
            _updateService?.ClearJustUpdatedFlag();
            string verDisplay = $"v{snapshot.CurrentVersion}";
            ShowToast(
                Loc.FormatApp("Update.ToastUpdatedTitleFormat", verDisplay),
                Loc.GetApp("Update.ToastUpdatedBody"));
        }
    }

    private bool ShouldStartOnboardingUpdateCheck(bool hasActiveOnboardingBuild)
    {
        if (_onboardingUpdateCheckCompletedThisSession
            || _wasJustUpdatedThisSession
            || hasActiveOnboardingBuild
            || _updateService is null)
        {
            return false;
        }

        if (_updateState.Phase is UpdatePhase.DisabledUnsupported
            or UpdatePhase.UpToDate
            or UpdatePhase.ChannelAheadOfStable)
        {
            return false;
        }

        return _updateState.AutoCheckEnabled;
    }

    private void AdvanceFromOnboardingUpdateCheck()
    {
        _onboardingUpdateCheckCompletedThisSession = true;
        if (!IsOnboardingActive || Onboarding.CurrentStep != OnboardingStep.UpdateCheck)
        {
            return;
        }

        bool isEnvOnly = (_lastState?.Settings.OnboardingCompleted == true) || HasAnyCompatibleSealedTemplate;
        if (!IsHostEnvironmentReady
            || (IsHostRemediationInProgress && _lastHostRemediationProgress is not { IsCompleted: true }))
        {
            Onboarding.EnterEnvironmentSetup(
                isEnvironmentOnlyMode: isEnvOnly,
                report: _lastHostPrerequisites,
                remediationProgress: _lastHostRemediationProgress,
                isRemediationInProgress: IsHostRemediationInProgress);
        }
        else if (isEnvOnly)
        {
            _onboardingDismissedThisSession = true;
            IsOnboardingActive = false;
        }
        else
        {
            Onboarding.EnterStandardOnboarding();
        }
    }

    private async Task<UpdateStateSnapshot> RefreshUpdateStatusForOnboardingAsync(CancellationToken cancellationToken)
    {
        if (_updateService is null)
        {
            return _updateState;
        }

        UpdateStateSnapshot snap = await _updateService.RefreshStatusAsync(cancellationToken);
        RunOnUiThread(() => ApplyUpdateSnapshot(snap));
        return snap;
    }

    private async Task<UpdateStateSnapshot> CheckForOnboardingUpdateAsync(
        bool isManual,
        CancellationToken cancellationToken)
    {
        if (_updateService is null)
        {
            return _updateState;
        }

        UpdateStateSnapshot snap = await _updateService.CheckForUpdatesAsync(
            isManual: isManual,
            skipAutoDownload: true,
            cancellationToken: cancellationToken);
        RunOnUiThread(() => ApplyUpdateSnapshot(snap));
        return snap;
    }

    private async Task<UpdateStateSnapshot> DownloadUpdateForOnboardingAsync()
    {
        if (_updateService is null)
        {
            return _updateState;
        }

        UpdateStateSnapshot snap = await _updateService.DownloadUpdateAsync();
        RunOnUiThread(() => ApplyUpdateSnapshot(snap));
        return snap;
    }

    private async Task<UpdateApplyLaunchResult?> ApplyOnboardingUpdateAndRestartAsync(bool skipConfirmationGate)
    {
        if (_updateService is null)
        {
            return new UpdateApplyLaunchResult(UpdateApplyLaunchStatus.Failed, Loc.GetApp("Update.ErrorGeneric"));
        }

        if (IsUpdateBlockedByActiveWork())
        {
            ShowDialog(new ModalDialogViewModel(
                kind: ModalDialogKind.Alert,
                title: Loc.GetApp("Update.BlockedByBuildTitle"),
                message: Loc.GetApp("Update.BlockedByBuildMessage"),
                primaryLabel: Loc.Instance.CommonClose,
                close: CloseDialog,
                isPrimaryDanger: false));
            return null;
        }

        if (!skipConfirmationGate
            && TryBuildUpdateConfirmationDialog(
                onConfirmAsync: () => Onboarding.ApplyConfirmedOnboardingUpdateAsync(),
                out ModalDialogViewModel? confirmDialog))
        {
            ShowDialog(confirmDialog!);
            return null;
        }

        string theme = SettingsViewModel.SerializeThemeMode(Settings.SelectedThemeMode);
        string lang = SandvisorLocalizer.ConfiguredLanguage;
        return await _updateService.ApplyStagedUpdateAndRestartAsync(lang, theme);
    }

    private bool IsUpdateBlockedByActiveWork()
    {
        return Library.IsBuilding
            || Library.IsTemplateBuilding
            || Library.HasActiveSoftwareJob
            || Onboarding.IsBuilding
            || Onboarding.IsCreatingTemplate
            || IsHostRemediationInProgress
            || Onboarding.IsRemediatingEnvironment;
    }

    private bool TryBuildUpdateConfirmationDialog(
        Func<Task> onConfirmAsync,
        out ModalDialogViewModel? dialog)
    {
        List<RunningSandboxInfo> ownRunning = CollectVisibleRunningUserSandboxes();
        bool hasAnyRunning = ownRunning.Count > 0 || _hasOtherUsersRunningSandboxes || _hasActiveTemplateMaintenance;
        bool isOffline = !IsServiceConnected;
        bool hasTierB = HasUpdateTierBImpact;

        if (!hasAnyRunning && !isOffline && !hasTierB)
        {
            dialog = null;
            return false;
        }

        string versionDisplay = PopoverUpdateVersionText;
        string title = hasAnyRunning
            ? Loc.GetApp("Update.ConfirmTitle")
            : Loc.GetApp("Update.ConfirmRestartTitle");
        string primaryLabel = hasAnyRunning
            ? Loc.GetApp("Update.ConfirmActionCloseAndUpdate")
            : Loc.GetApp("Update.ConfirmActionContinue");
        string message = BuildUpdateConfirmationMessage(versionDisplay, ownRunning, isOffline, hasTierB);

        dialog = new ModalDialogViewModel(
            kind: ModalDialogKind.Confirm,
            title: title,
            message: message,
            primaryLabel: primaryLabel,
            close: CloseDialog,
            isPrimaryDanger: false,
            cancelLabel: Loc.Instance.CommonCancel,
            onPrimaryAsync: onConfirmAsync);
        return true;
    }

    // ---------- Top-Bar Trigger Priority Helpers (P1 Offline > P2 Busy > P3 Warn > P4 Manual DL > P5 Ready > P6 Available > P7 Idle) ----------

    public bool IsManualUpdateDownloadOrVerify =>
        (_updateState.Phase is UpdatePhase.Downloading or UpdatePhase.Verifying)
        && !_updateState.IsBackgroundDownload;

    public bool IsUpdateReadyToRestart => _updateState.Phase == UpdatePhase.ReadyToRestart;

    public bool IsUpdateAvailable => _updateState.Phase == UpdatePhase.Available;

    public bool IsUpdateDownloading => _updateState.Phase == UpdatePhase.Downloading;

    public bool IsUpdateVerifying => _updateState.Phase == UpdatePhase.Verifying;

    public bool IsUpdateError => _updateState.Phase == UpdatePhase.Error;

    public bool HasUpdateTierBImpact =>
        _lastState is not null
        && _updateState.Phase is UpdatePhase.Available or UpdatePhase.Downloading or UpdatePhase.Verifying or UpdatePhase.ReadyToRestart
        && TrayDaemonHost.HasTierBImpactOnInstalledResources(_lastState, _updateState);

    public bool IsTopBarStatusUpdateReadyIcon =>
        IsServiceConnected
        && !IsSidebarStatusBusy
        && !IsStandbyDotWarn
        && !IsManualUpdateDownloadOrVerify
        && IsUpdateReadyToRestart;

    public bool IsTopBarStatusIconDotBlue => IsTopBarStatusIconOnly && IsUpdateAvailable;

    public bool IsTopBarStatusIconDotOn => IsTopBarStatusIconOnly && !IsUpdateAvailable && IsStandbyDotOn;

    public bool IsTopBarStatusIconDotOff => IsTopBarStatusIconOnly && !IsUpdateAvailable && !IsStandbyDotOn;

    // ---------- Status Popover Update Card Bindings (Minimal 292px) ----------

    public bool HasStatusPopoverUpdateCard =>
        _updateState.Phase is UpdatePhase.Available
            or UpdatePhase.Downloading
            or UpdatePhase.Verifying
            or UpdatePhase.ReadyToRestart
            or UpdatePhase.Error;

    public bool IsPopoverUpdateAvailable => _updateState.Phase == UpdatePhase.Available;

    public bool IsPopoverUpdateDownloadingOrVerifying => _updateState.Phase is UpdatePhase.Downloading or UpdatePhase.Verifying;

    public bool IsPopoverUpdateReady => _updateState.Phase == UpdatePhase.ReadyToRestart;

    public bool IsPopoverUpdateError => _updateState.Phase == UpdatePhase.Error;

    public string PopoverUpdateVersionText =>
        string.IsNullOrWhiteSpace(_updateState.TargetVersion) ? string.Empty : $"v{_updateState.TargetVersion}";

    public bool PopoverUpdateIsPrerelease => _updateState.TargetIsPrerelease;

    public string PopoverUpdateSizeText => FormatUpdateBytes(_updateState.FileSizeBytes);

    public bool HasPopoverUpdatePauseBadge =>
        IsPopoverUpdateAvailable
        && (_updateState.PausedForMeteredNetwork || _updateState.PausedForLowDiskSpace || _updateState.PausedForServiceOffline);

    public string PopoverUpdatePauseBadgeText =>
        _updateState.PausedForServiceOffline
            ? Loc.GetApp("Update.PausedServiceOffline")
            : _updateState.PausedForMeteredNetwork
                ? Loc.GetApp("Update.PausedMetered")
                : _updateState.PausedForLowDiskSpace
                    ? Loc.GetApp("Update.PausedLowDisk")
                    : string.Empty;

    public string PopoverUpdatePauseBadgeTooltip =>
        _updateState.PausedForServiceOffline
            ? Loc.GetApp("Update.PausedServiceOfflineTip")
            : _updateState.PausedForMeteredNetwork
                ? Loc.GetApp("Update.PausedMeteredTip")
                : _updateState.PausedForLowDiskSpace
                    ? Loc.GetApp("Update.PausedLowDiskTip")
                    : string.Empty;

    public bool CanDownloadUpdateFromUi => IsServiceConnected && IsPopoverUpdateAvailable;

    public string PopoverUpdateDownloadingTitle =>
        IsUpdateVerifying
            ? Loc.GetApp("Update.VerifyingStatus")
            : Loc.FormatApp("Update.DownloadingTitleFormat", PopoverUpdateVersionText);

    public string PopoverUpdateProgressPercentText => $"{_updateState.ProgressPercent}%";

    public double PopoverUpdateProgressPercent => _updateState.ProgressPercent;

    public string PopoverUpdateDownloadedText =>
        $"{FormatUpdateBytes(_updateState.DownloadedBytes)} / {FormatUpdateBytes(_updateState.FileSizeBytes)}";

    public bool HasPopoverReadyRunningTip =>
        IsPopoverUpdateReady && (CountRunningUserSandboxes() > 0 || _hasOtherUsersRunningSandboxes || _hasActiveTemplateMaintenance);

    public bool ShowPopoverTierBWarning => IsPopoverUpdateReady && HasUpdateTierBImpact;

    public string PopoverUpdateErrorText =>
        string.IsNullOrWhiteSpace(_updateState.ErrorMessage)
            ? Loc.GetApp("Update.ErrorGeneric")
            : _updateState.ErrorMessage;

    // ---------- Update Commands ----------

    [RelayCommand]
    private async Task CheckForUpdatesAsync()
    {
        if (_updateService is null)
        {
            return;
        }

        try
        {
            UpdateStateSnapshot snap = await _updateService.CheckForUpdatesAsync();
            RunOnUiThread(() => ApplyUpdateSnapshot(snap));
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            AppDiagnostics.Warning("Updater", "Manual update check failed.", ex);
        }
    }

    [RelayCommand]
    private async Task DownloadUpdateAsync()
    {
        if (_updateService is null || !IsServiceConnected)
        {
            return;
        }

        try
        {
            UpdateStateSnapshot snap = await _updateService.DownloadUpdateAsync();
            RunOnUiThread(() => ApplyUpdateSnapshot(snap));
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            AppDiagnostics.Warning("Updater", "Manual update download failed.", ex);
        }
    }

    [RelayCommand]
    private async Task CancelUpdateDownloadAsync()
    {
        if (_updateService is null)
        {
            return;
        }

        try
        {
            await _updateService.CancelDownloadAsync();
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            AppDiagnostics.Warning("Updater", "Canceling update download failed.", ex);
        }
    }

    [RelayCommand]
    private async Task SkipUpdateVersionAsync()
    {
        if (_updateService is null)
        {
            return;
        }

        try
        {
            UpdateStateSnapshot snap = await _updateService.SkipUpdateAsync();
            RunOnUiThread(() => ApplyUpdateSnapshot(snap));
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            AppDiagnostics.Warning("Updater", "Skipping update version failed.", ex);
        }
    }

    [RelayCommand]
    private void OpenUpdateReleaseNotes()
    {
        string targetUrl = !string.IsNullOrWhiteSpace(_updateState.TargetVersion)
            ? UpdateFeedClient.BuildReleaseNotesUrl(_updateState.TargetVersion)
            : UpdateFeedClient.DefaultReleasesPageUrl;
        OpenSafeGitHubReleaseUrl(targetUrl);
    }

    [RelayCommand]
    private void OpenReleasesPage()
    {
        OpenSafeGitHubReleaseUrl(UpdateFeedClient.DefaultReleasesPageUrl);
    }

    [RelayCommand]
    private async Task RequestRestartToUpdateAsync()
    {
        IsStatusPopoverOpen = false;
        if (_updateService is null || _updateState.Phase != UpdatePhase.ReadyToRestart)
        {
            return;
        }

        // Safety Gate A: Block while a base image build, template build, template software job, or host environment remediation is actively running.
        if (IsUpdateBlockedByActiveWork())
        {
            ShowDialog(new ModalDialogViewModel(
                kind: ModalDialogKind.Alert,
                title: Loc.GetApp("Update.BlockedByBuildTitle"),
                message: Loc.GetApp("Update.BlockedByBuildMessage"),
                primaryLabel: Loc.Instance.CommonClose,
                close: CloseDialog,
                isPrimaryDanger: false));
            return;
        }

        // Safety Gate B: Confirm if any sandboxes (own or other users), maintenance sessions,
        // offline service unknown state, or Tier B template impact apply.
        if (TryBuildUpdateConfirmationDialog(ExecuteApplyUpdateAsync, out ModalDialogViewModel? confirmDialog))
        {
            ShowDialog(confirmDialog!);
            return;
        }

        await ExecuteApplyUpdateAsync();
    }

    internal async Task UpdatePreferencesFromSettingsAsync(
        UpdateChannel? channel,
        bool? autoCheckEnabled,
        bool? autoDownloadEnabled)
    {
        if (_updateService is null)
        {
            return;
        }

        try
        {
            UpdateStateSnapshot snap = await _updateService.UpdatePreferencesAsync(
                channel,
                autoCheckEnabled,
                autoDownloadEnabled);
            RunOnUiThread(() => ApplyUpdateSnapshot(snap));
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            AppDiagnostics.Warning("Updater", "Updating auto-update preferences failed.", ex);
            RunOnUiThread(() => Settings.ApplyUpdateSnapshot(_updateState, HasUpdateTierBImpact));
        }
    }

    private async Task ExecuteApplyUpdateAsync()
    {
        if (_updateService is null)
        {
            return;
        }

        string theme = SettingsViewModel.SerializeThemeMode(Settings.SelectedThemeMode);
        string lang = SandvisorLocalizer.ConfiguredLanguage;

        UpdateApplyLaunchResult result = await _updateService.ApplyStagedUpdateAndRestartAsync(lang, theme);
        switch (result.Status)
        {
            case UpdateApplyLaunchStatus.Launched:
                // TrayDaemonHost (or Setup) will cleanly close the app and relaunch after upgrading.
                break;

            case UpdateApplyLaunchStatus.UserCancelled:
                ShowToast(Loc.Instance.SettingsSectionUpdates, Loc.GetApp("Update.CancelledToast"));
                break;

            case UpdateApplyLaunchStatus.StagedFileMissing:
                ShowToast(Loc.Instance.SettingsSectionUpdates, Loc.GetApp("Update.StagedMissingToast"), ToastSeverity.Warning);
                break;

            default:
                ShowErrorDialog(result.ErrorMessage ?? Loc.GetApp("Update.ErrorGeneric"));
                break;
        }
    }

    private List<RunningSandboxInfo> CollectVisibleRunningUserSandboxes()
    {
        var list = new List<RunningSandboxInfo>();
        for (int i = 0; i < _lastRunning.Count; i++)
        {
            if (!_lastRunning[i].IsTemplateMaintenance)
            {
                list.Add(_lastRunning[i]);
            }
        }

        return list;
    }

    private string BuildUpdateConfirmationMessage(
        string versionDisplay,
        List<RunningSandboxInfo> running,
        bool isOffline,
        bool hasTierB)
    {
        var sb = new StringBuilder();
        if (running.Count > 0)
        {
            sb.AppendLine(Loc.FormatApp("Update.ConfirmRunningIntroFormat", versionDisplay));
            sb.AppendLine();
            for (int i = 0; i < running.Count; i++)
            {
                RunningSandboxInfo item = running[i];
                string tag = item.LifecycleMode == LifecycleMode.Ephemeral
                    ? Loc.GetApp("Update.ConfirmEphemeralTag")
                    : Loc.GetApp("Update.ConfirmPersistentTag");
                sb.AppendLine(Loc.FormatApp("Update.ConfirmSandboxItemFormat", item.Name, tag));
            }
        }

        if (_hasOtherUsersRunningSandboxes)
        {
            if (sb.Length > 0)
            {
                sb.AppendLine();
            }

            sb.AppendLine(Loc.GetApp("Update.ConfirmOtherUsersLine"));
        }

        if (_hasActiveTemplateMaintenance)
        {
            if (sb.Length > 0)
            {
                sb.AppendLine();
            }

            sb.AppendLine(Loc.GetApp("Update.ConfirmMaintenanceLine"));
        }

        if (isOffline)
        {
            if (sb.Length > 0)
            {
                sb.AppendLine();
            }

            sb.AppendLine(Loc.GetApp("Update.ConfirmOfflineLine"));
        }

        if (hasTierB)
        {
            if (sb.Length > 0)
            {
                sb.AppendLine();
            }

            sb.AppendLine(Loc.GetApp("Update.ConfirmTierBLine"));
        }

        return sb.ToString().TrimEnd();
    }

    private async Task<UpdateStageOutcome> StageUpdatePackageDirectAsync(
        StageUpdatePackageRequest request,
        CancellationToken cancellationToken)
    {
        try
        {
            IpcResponse response = await _backend.SendAsync(
                new IpcRequest(
                    Guid.NewGuid().ToString("N"),
                    IpcCommands.StageVerifiedUpdatePackage,
                    StageUpdatePackage: request),
                cancellationToken).ConfigureAwait(false);

            return response.Success && !string.IsNullOrWhiteSpace(response.StagedUpdateInstallerPath)
                ? new UpdateStageOutcome(true, response.StagedUpdateInstallerPath)
                : new UpdateStageOutcome(false, ErrorMessage: response.ErrorMessage ?? "Update staging failed.");
        }
        catch (Exception ex) when (ex is not OutOfMemoryException and not OperationCanceledException)
        {
            return new UpdateStageOutcome(false, ErrorMessage: ex.Message);
        }
    }

    private void NotifyUpdatePropertiesChanged()
    {
        OnPropertyChanged(nameof(IsManualUpdateDownloadOrVerify));
        OnPropertyChanged(nameof(IsUpdateReadyToRestart));
        OnPropertyChanged(nameof(IsUpdateAvailable));
        OnPropertyChanged(nameof(IsUpdateDownloading));
        OnPropertyChanged(nameof(IsUpdateVerifying));
        OnPropertyChanged(nameof(IsUpdateError));
        OnPropertyChanged(nameof(HasUpdateTierBImpact));
        OnPropertyChanged(nameof(IsTopBarStatusIconOnly));
        OnPropertyChanged(nameof(IsTopBarStatusUpdateReadyIcon));
        OnPropertyChanged(nameof(IsTopBarStatusBusyPill));
        OnPropertyChanged(nameof(IsTopBarStatusWarnPill));
        OnPropertyChanged(nameof(IsTopBarStatusOfflinePill));
        OnPropertyChanged(nameof(IsTopBarStatusIconDotBlue));
        OnPropertyChanged(nameof(IsTopBarStatusIconDotOn));
        OnPropertyChanged(nameof(IsTopBarStatusIconDotOff));
        OnPropertyChanged(nameof(StandbyStatusText));
        OnPropertyChanged(nameof(StandbyTooltipText));
        OnPropertyChanged(nameof(HasStatusPopoverUpdateCard));
        OnPropertyChanged(nameof(IsPopoverUpdateAvailable));
        OnPropertyChanged(nameof(IsPopoverUpdateDownloadingOrVerifying));
        OnPropertyChanged(nameof(IsPopoverUpdateReady));
        OnPropertyChanged(nameof(IsPopoverUpdateError));
        OnPropertyChanged(nameof(PopoverUpdateVersionText));
        OnPropertyChanged(nameof(PopoverUpdateIsPrerelease));
        OnPropertyChanged(nameof(PopoverUpdateSizeText));
        OnPropertyChanged(nameof(HasPopoverUpdatePauseBadge));
        OnPropertyChanged(nameof(PopoverUpdatePauseBadgeText));
        OnPropertyChanged(nameof(PopoverUpdatePauseBadgeTooltip));
        OnPropertyChanged(nameof(CanDownloadUpdateFromUi));
        OnPropertyChanged(nameof(PopoverUpdateDownloadingTitle));
        OnPropertyChanged(nameof(PopoverUpdateProgressPercentText));
        OnPropertyChanged(nameof(PopoverUpdateProgressPercent));
        OnPropertyChanged(nameof(PopoverUpdateDownloadedText));
        OnPropertyChanged(nameof(HasPopoverReadyRunningTip));
        OnPropertyChanged(nameof(ShowPopoverTierBWarning));
        OnPropertyChanged(nameof(PopoverUpdateErrorText));
    }

    internal static void OpenSafeGitHubReleaseUrl(string? candidateUrl)
    {
        string urlToOpen = UpdateFeedClient.DefaultReleasesPageUrl;
        if (!string.IsNullOrWhiteSpace(candidateUrl)
            && Uri.TryCreate(candidateUrl.Trim(), UriKind.Absolute, out Uri? parsed)
            && string.Equals(parsed.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase)
            && parsed.IsDefaultPort
            && string.IsNullOrEmpty(parsed.UserInfo)
            && string.Equals(parsed.Host, "github.com", StringComparison.OrdinalIgnoreCase)
            && parsed.AbsolutePath.StartsWith("/JerryLinLinLin/sandvisor/releases", StringComparison.Ordinal))
        {
            urlToOpen = parsed.AbsoluteUri;
        }

        try
        {
            Process.Start(new ProcessStartInfo
            {
                FileName = urlToOpen,
                UseShellExecute = true,
            });
        }
        catch (Exception ex) when (ex is System.ComponentModel.Win32Exception or InvalidOperationException or IOException)
        {
            AppDiagnostics.Warning("Updater", $"Failed to open release notes URL '{urlToOpen}'.", ex);
        }
    }

    internal static string FormatUpdateBytes(long bytes)
    {
        if (bytes <= 0)
        {
            return "0 MB";
        }

        double mb = bytes / (1024.0 * 1024.0);
        return string.Create(CultureInfo.InvariantCulture, $"{mb:0.0} MB");
    }
}
