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
    private CancellationTokenSource? _updateModalNotesCts;
    private string? _lastModalNotesRequestedVersion;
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
        CancelUpdateModalNotesLoad();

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
        if (!string.IsNullOrWhiteSpace(snapshot.TargetVersion)
            && string.Equals(_updateState.TargetVersion, snapshot.TargetVersion, StringComparison.OrdinalIgnoreCase))
        {
            if (string.IsNullOrWhiteSpace(snapshot.ReleaseNotes)
                && !string.IsNullOrWhiteSpace(_updateState.ReleaseNotes))
            {
                snapshot = snapshot with { ReleaseNotes = _updateState.ReleaseNotes };
            }

            if (snapshot.PublishedAtUtc is null && _updateState.PublishedAtUtc is not null)
            {
                snapshot = snapshot with { PublishedAtUtc = _updateState.PublishedAtUtc };
            }
        }

        _updateState = snapshot;
        if (!string.IsNullOrWhiteSpace(snapshot.JustUpdatedFromVersion))
        {
            _wasJustUpdatedThisSession = true;
        }

        Settings.ApplyUpdateSnapshot(snapshot, HasUpdateTierBImpact);
        Onboarding.ApplyUpdateSnapshot(snapshot);
        SyncUpdateModalState();

        if (IsUpdateModalOpen
            && !HasUpdateModalCandidate
            && _updateState.Phase != UpdatePhase.Checking)
        {
            IsUpdateModalOpen = false;
        }
        else if (IsUpdateModalOpen
            && HasUpdateModalCandidate
            && !string.IsNullOrWhiteSpace(_updateState.TargetVersion)
            && string.IsNullOrWhiteSpace(_updateState.ReleaseNotes)
            && !string.Equals(_lastModalNotesRequestedVersion, _updateState.TargetVersion, StringComparison.OrdinalIgnoreCase))
        {
            EnsureReleaseNotesForOpenModal();
        }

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
            || Apps.IsBackgroundAppInstallActive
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

        string versionDisplay = TargetUpdateVersionText;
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

    // ---------- Dedicated Top-Bar Update Trigger (Proposal A — Independent From Activity Status) ----------

    public bool IsManualUpdateDownloadOrVerify =>
        (_updateState.Phase is UpdatePhase.Downloading or UpdatePhase.Verifying)
        && !_updateState.IsBackgroundDownload;

    public bool IsUpdateReadyToRestart => _updateState.Phase == UpdatePhase.ReadyToRestart;

    public bool IsUpdateAvailable => _updateState.Phase == UpdatePhase.Available;

    public bool IsUpdateDownloading => _updateState.Phase == UpdatePhase.Downloading;

    public bool IsUpdateVerifying => _updateState.Phase == UpdatePhase.Verifying;

    public bool IsUpdateError => _updateState.Phase == UpdatePhase.Error;

    public bool HasUpdateModalCandidate =>
        _updateState.Phase is UpdatePhase.Available
            or UpdatePhase.Downloading
            or UpdatePhase.Verifying
            or UpdatePhase.ReadyToRestart
            or UpdatePhase.Error;

    public bool HasUpdateTierBImpact =>
        _lastState is not null
        && _updateState.Phase is UpdatePhase.Available or UpdatePhase.Downloading or UpdatePhase.Verifying or UpdatePhase.ReadyToRestart
        && TrayDaemonHost.HasTierBImpactOnInstalledResources(_lastState, _updateState);

    public bool IsTopBarUpdateReadyButton => IsUpdateReadyToRestart;

    public bool IsTopBarUpdateDownloadingButton => IsManualUpdateDownloadOrVerify;

    public bool IsTopBarUpdateAvailableButton => IsUpdateAvailable;

    public bool IsTopBarUpdateErrorButton => IsUpdateError;

    public bool ShowTopBarUpdateButton =>
        IsTopBarUpdateReadyButton
        || IsTopBarUpdateDownloadingButton
        || IsTopBarUpdateAvailableButton
        || IsTopBarUpdateErrorButton;

    public string TargetUpdateVersionText =>
        string.IsNullOrWhiteSpace(_updateState.TargetVersion) ? string.Empty : $"v{_updateState.TargetVersion}";

    public string TopBarUpdateReadyText =>
        string.IsNullOrWhiteSpace(TargetUpdateVersionText)
            ? Loc.Instance.UpdateReadyTitle
            : Loc.FormatApp("Update.TopBarReadyFormat", TargetUpdateVersionText);

    public string TopBarUpdateDownloadingText =>
        IsUpdateVerifying
            ? Loc.GetApp("Update.VerifyingPill")
            : Loc.FormatApp("Update.DownloadingPillFormat", _updateState.ProgressPercent);

    public string TopBarUpdateTooltipText
    {
        get
        {
            if (IsTopBarUpdateReadyButton)
            {
                return Loc.FormatApp("Update.TooltipReadyFormat", TargetUpdateVersionText);
            }

            if (IsTopBarUpdateDownloadingButton)
            {
                return IsUpdateVerifying
                    ? Loc.GetApp("Update.VerifyingStatus")
                    : Loc.FormatApp(
                        "Update.TooltipDownloadingFormat",
                        TargetUpdateVersionText,
                        $"{FormatUpdateBytes(_updateState.DownloadedBytes)} / {FormatUpdateBytes(_updateState.FileSizeBytes)}");
            }

            if (IsTopBarUpdateAvailableButton)
            {
                return Loc.FormatApp("Update.TooltipAvailableFormat", TargetUpdateVersionText);
            }

            if (IsTopBarUpdateErrorButton)
            {
                return string.IsNullOrWhiteSpace(_updateState.ErrorMessage)
                    ? Loc.GetApp("Update.ErrorGeneric")
                    : _updateState.ErrorMessage;
            }

            return string.Empty;
        }
    }

    // ---------- Update Modal Commands & Live Sync ----------

    [RelayCommand]
    private void OpenUpdateModal()
    {
        CloseTransientPopovers();
        if (!HasUpdateModalCandidate)
        {
            return;
        }

        SyncUpdateModalState();
        IsUpdateModalOpen = true;
        EnsureReleaseNotesForOpenModal();
    }

    [RelayCommand]
    private void CloseUpdateModal()
    {
        IsUpdateModalOpen = false;
    }

    private void SyncUpdateModalState()
    {
        UpdateModal.SyncState(
            snapshot: _updateState,
            isServiceConnected: IsServiceConnected,
            hasTierBImpact: HasUpdateTierBImpact,
            isBlockedByActiveWork: IsUpdateBlockedByActiveWork(),
            runningUserSandboxes: CollectVisibleRunningUserSandboxes(),
            hasOtherUsersRunningSandboxes: _hasOtherUsersRunningSandboxes,
            hasActiveTemplateMaintenance: _hasActiveTemplateMaintenance);
    }

    private void EnsureReleaseNotesForOpenModal()
    {
        if (_updateService is null
            || _disposed
            || !IsUpdateModalOpen
            || string.IsNullOrWhiteSpace(_updateState.TargetVersion)
            || !string.IsNullOrWhiteSpace(_updateState.ReleaseNotes))
        {
            UpdateModal.IsLoadingReleaseNotes = false;
            return;
        }

        CancelUpdateModalNotesLoad();
        var cts = new CancellationTokenSource();
        _updateModalNotesCts = cts;
        string requestedVersion = _updateState.TargetVersion;
        _lastModalNotesRequestedVersion = requestedVersion;
        UpdateModal.IsLoadingReleaseNotes = true;
        _ = LoadReleaseNotesForOpenModalAsync(requestedVersion, cts);
    }

    private async Task LoadReleaseNotesForOpenModalAsync(string requestedVersion, CancellationTokenSource cts)
    {
        try
        {
            if (_updateService is null)
            {
                return;
            }

            UpdateStateSnapshot snap = await _updateService.EnsureReleaseNotesLoadedAsync(cts.Token);
            RunOnUiThread(() =>
            {
                if (_disposed || !ReferenceEquals(_updateModalNotesCts, cts))
                {
                    return;
                }

                // Merge only ReleaseNotes / PublishedAtUtc when TargetVersion still matches so an
                // older async response can never overwrite a newer download/verify/ready snapshot.
                if (string.Equals(_updateState.TargetVersion, snap.TargetVersion, StringComparison.OrdinalIgnoreCase))
                {
                    string? nextNotes = string.IsNullOrWhiteSpace(_updateState.ReleaseNotes)
                        ? snap.ReleaseNotes
                        : _updateState.ReleaseNotes;
                    DateTimeOffset? nextPublishedAt = _updateState.PublishedAtUtc ?? snap.PublishedAtUtc;
                    if (!string.Equals(nextNotes, _updateState.ReleaseNotes, StringComparison.Ordinal)
                        || nextPublishedAt != _updateState.PublishedAtUtc)
                    {
                        ApplyUpdateSnapshot(_updateState with
                        {
                            ReleaseNotes = nextNotes,
                            PublishedAtUtc = nextPublishedAt,
                        });
                    }
                }
            });
        }
        catch (OperationCanceledException)
        {
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            AppDiagnostics.Debug("Updater", $"Fallback release notes load failed for v{requestedVersion}: {ex.Message}");
        }
        finally
        {
            RunOnUiThread(() =>
            {
                if (ReferenceEquals(_updateModalNotesCts, cts))
                {
                    UpdateModal.IsLoadingReleaseNotes = false;
                    _updateModalNotesCts = null;
                    cts.Dispose();
                }
            });
        }
    }

    private void CancelUpdateModalNotesLoad()
    {
        CancellationTokenSource? cts = _updateModalNotesCts;
        _updateModalNotesCts = null;
        _lastModalNotesRequestedVersion = null;
        if (cts is not null)
        {
            try
            {
                cts.Cancel();
            }
            catch (ObjectDisposedException)
            {
            }

            cts.Dispose();
        }

        UpdateModal.IsLoadingReleaseNotes = false;
    }

    // ---------- Update Commands ----------

    [RelayCommand]
    private async Task CheckForUpdatesAsync()
    {
        if (_updateService is null)
        {
            return;
        }

        _lastModalNotesRequestedVersion = null;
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

    private async Task SkipUpdateFromModalAsync()
    {
        await SkipUpdateVersionAsync();
        if (_updateState.Phase != UpdatePhase.Available)
        {
            IsUpdateModalOpen = false;
        }
    }

    private void OpenUpdateDetailsOrReleaseNotes()
    {
        if (HasUpdateModalCandidate)
        {
            OpenUpdateModal();
            return;
        }

        OpenUpdateReleaseNotes();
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

    private async Task ExecuteModalRestartToUpdateAsync()
    {
        if (_updateService is null || _updateState.Phase != UpdatePhase.ReadyToRestart)
        {
            return;
        }

        // Re-check active work right before closing the modal in case a build just started.
        if (IsUpdateBlockedByActiveWork())
        {
            SyncUpdateModalState();
            return;
        }

        // The Update Modal already displayed running sandboxes, template maintenance, offline notice,
        // and Tier B impact inline — close the modal and start the installer directly without double-prompting.
        IsUpdateModalOpen = false;
        await ExecuteApplyUpdateAsync();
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
        OnPropertyChanged(nameof(HasUpdateModalCandidate));
        OnPropertyChanged(nameof(HasUpdateTierBImpact));
        OnPropertyChanged(nameof(IsTopBarUpdateReadyButton));
        OnPropertyChanged(nameof(IsTopBarUpdateDownloadingButton));
        OnPropertyChanged(nameof(IsTopBarUpdateAvailableButton));
        OnPropertyChanged(nameof(IsTopBarUpdateErrorButton));
        OnPropertyChanged(nameof(ShowTopBarUpdateButton));
        OnPropertyChanged(nameof(TargetUpdateVersionText));
        OnPropertyChanged(nameof(TopBarUpdateReadyText));
        OnPropertyChanged(nameof(TopBarUpdateDownloadingText));
        OnPropertyChanged(nameof(TopBarUpdateTooltipText));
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
