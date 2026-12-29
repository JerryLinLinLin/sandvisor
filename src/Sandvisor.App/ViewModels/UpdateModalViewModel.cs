using System.Collections.ObjectModel;
using System.Globalization;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using Sandvisor.App.Localization;
using Sandvisor.Core.Localization;
using Sandvisor.Core.Models;
using Sandvisor.Core.Updates;
using Sandvisor.UI.Controls;

namespace Sandvisor.App.ViewModels;

public sealed class UpdateReleaseNoteItemViewModel(string text, string? prReferences)
{
    public string Text { get; } = text;

    public string PrSuffix { get; } = string.IsNullOrWhiteSpace(prReferences)
        ? string.Empty
        : $" {prReferences}";

    public bool HasPrSuffix => !string.IsNullOrWhiteSpace(prReferences);
}

public sealed class UpdateReleaseNoteSectionViewModel(
    IconKind iconKind,
    string title,
    IReadOnlyList<UpdateReleaseNoteItemViewModel> items)
{
    public IconKind IconKind { get; } = iconKind;

    public string Title { get; } = title;

    public IReadOnlyList<UpdateReleaseNoteItemViewModel> Items { get; } = items;
}

public sealed class UpdateRunningSandboxImpactItem(
    string sandboxId,
    string name,
    LifecycleMode lifecycleMode)
{
    public string SandboxId { get; } = sandboxId;

    public string Name { get; } = name;

    public LifecycleMode LifecycleMode { get; } = lifecycleMode;

    public string ModeTagText => LifecycleMode == LifecycleMode.Ephemeral
        ? Loc.GetApp("Update.ConfirmEphemeralTag")
        : Loc.GetApp("Update.ConfirmPersistentTag");
}

public sealed partial class UpdateModalViewModel : ObservableObject
{
    private readonly Action _closeModal;
    private readonly Func<Task> _downloadAsync;
    private readonly Func<Task> _cancelDownloadAsync;
    private readonly Func<Task> _skipVersionAsync;
    private readonly Func<Task> _retryCheckAsync;
    private readonly Func<Task> _restartAndUpdateAsync;
    private readonly Action _openGitHubRelease;

    private UpdateStateSnapshot _snapshot = new(
        Phase: UpdatePhase.Idle,
        Channel: UpdateChannel.Stable,
        AutoCheckEnabled: true,
        AutoDownloadEnabled: true,
        CurrentVersion: SettingsViewModel.ResolveCurrentVersionNumber());
    private bool _isServiceConnected = true;
    private bool _hasTierBImpact;
    private bool _isBlockedByActiveWork;
    private bool _hasOtherUsersRunningSandboxes;
    private bool _hasActiveTemplateMaintenance;
    private string? _parsedNotesSource;
    private string? _parsedNotesLanguage;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(ShowLoadingNotesSpinner))]
    [NotifyPropertyChangedFor(nameof(ShowNoNotesFallback))]
    public partial bool IsLoadingReleaseNotes { get; set; }

    public ObservableCollection<UpdateReleaseNoteSectionViewModel> ReleaseNoteSections { get; } = [];

    public ObservableCollection<UpdateRunningSandboxImpactItem> RunningSandboxes { get; } = [];

    public UpdateModalViewModel(
        Action closeModal,
        Func<Task> downloadAsync,
        Func<Task> cancelDownloadAsync,
        Func<Task> skipVersionAsync,
        Func<Task> retryCheckAsync,
        Func<Task> restartAndUpdateAsync,
        Action openGitHubRelease)
    {
        ArgumentNullException.ThrowIfNull(closeModal);
        ArgumentNullException.ThrowIfNull(downloadAsync);
        ArgumentNullException.ThrowIfNull(cancelDownloadAsync);
        ArgumentNullException.ThrowIfNull(skipVersionAsync);
        ArgumentNullException.ThrowIfNull(retryCheckAsync);
        ArgumentNullException.ThrowIfNull(restartAndUpdateAsync);
        ArgumentNullException.ThrowIfNull(openGitHubRelease);

        _closeModal = closeModal;
        _downloadAsync = downloadAsync;
        _cancelDownloadAsync = cancelDownloadAsync;
        _skipVersionAsync = skipVersionAsync;
        _retryCheckAsync = retryCheckAsync;
        _restartAndUpdateAsync = restartAndUpdateAsync;
        _openGitHubRelease = openGitHubRelease;
    }

    public bool IsChecking => _snapshot.Phase == UpdatePhase.Checking;

    public bool IsAvailable => _snapshot.Phase == UpdatePhase.Available;

    public bool IsDownloading => _snapshot.Phase == UpdatePhase.Downloading;

    public bool IsVerifying => _snapshot.Phase == UpdatePhase.Verifying;

    public bool IsDownloadingOrVerifying => _snapshot.Phase is UpdatePhase.Downloading or UpdatePhase.Verifying;

    public bool IsReady => _snapshot.Phase == UpdatePhase.ReadyToRestart;

    public bool IsError => _snapshot.Phase == UpdatePhase.Error;

    public bool ShowHeaderCheckingSpinner => IsChecking;

    public bool ShowHeaderReadyIcon => IsReady;

    public bool ShowHeaderDownloadIcon => IsAvailable || IsDownloadingOrVerifying;

    public bool ShowHeaderErrorIcon => IsError;

    public string HeaderTitle => _snapshot.Phase switch
    {
        UpdatePhase.Checking => Loc.GetApp("Update.Checking"),
        UpdatePhase.ReadyToRestart => Loc.Instance.UpdateReadyTitle,
        UpdatePhase.Available => Loc.Instance.UpdateAvailableTitle,
        UpdatePhase.Verifying or UpdatePhase.Applying => Loc.GetApp("Update.VerifyingStatus"),
        UpdatePhase.Downloading => Loc.FormatApp("Update.DownloadingTitleFormat", TargetVersionText),
        UpdatePhase.Error => Loc.Instance.UpdateModalErrorTitle,
        _ => Loc.Instance.UpdateAvailableTitle,
    };

    public bool IsPrerelease => _snapshot.TargetIsPrerelease && HasTargetVersion;

    public bool HasTargetVersion => !string.IsNullOrWhiteSpace(_snapshot.TargetVersion);

    public string CurrentVersionText =>
        string.IsNullOrWhiteSpace(_snapshot.CurrentVersion) ? string.Empty : $"v{_snapshot.CurrentVersion}";

    public string TargetVersionText =>
        string.IsNullOrWhiteSpace(_snapshot.TargetVersion) ? string.Empty : $"v{_snapshot.TargetVersion}";

    public bool HasPublishedDate => _snapshot.PublishedAtUtc.HasValue && _snapshot.PublishedAtUtc.Value != default;

    public string PublishedDateText
    {
        get
        {
            if (!HasPublishedDate)
            {
                return string.Empty;
            }

            DateTime localDate = _snapshot.PublishedAtUtc!.Value.ToLocalTime().DateTime;
            CultureInfo culture = ResolveDisplayCulture();
            return localDate.ToString("d", culture);
        }
    }

    public bool HasFileSize => _snapshot.FileSizeBytes > 0;

    public string FileSizeText => MainViewModel.FormatUpdateBytes(_snapshot.FileSizeBytes);

    public bool HasPauseBadge =>
        IsAvailable
        && (_snapshot.PausedForServiceOffline || _snapshot.PausedForMeteredNetwork || _snapshot.PausedForLowDiskSpace);

    public string PauseBadgeText =>
        _snapshot.PausedForServiceOffline
            ? Loc.GetApp("Update.PausedServiceOffline")
            : _snapshot.PausedForMeteredNetwork
                ? Loc.GetApp("Update.PausedMetered")
                : _snapshot.PausedForLowDiskSpace
                    ? Loc.GetApp("Update.PausedLowDisk")
                    : string.Empty;

    public string PauseBadgeTooltip =>
        _snapshot.PausedForServiceOffline
            ? Loc.GetApp("Update.PausedServiceOfflineTip")
            : _snapshot.PausedForMeteredNetwork
                ? Loc.GetApp("Update.PausedMeteredTip")
                : _snapshot.PausedForLowDiskSpace
                    ? Loc.GetApp("Update.PausedLowDiskTip")
                    : string.Empty;

    public string DownloadingSummaryText =>
        IsVerifying
            ? Loc.GetApp("Update.VerifyingStatus")
            : Loc.FormatApp(
                "Update.ModalDownloadingSummaryFormat",
                TargetVersionText,
                $"{MainViewModel.FormatUpdateBytes(_snapshot.DownloadedBytes)} / {MainViewModel.FormatUpdateBytes(_snapshot.FileSizeBytes)}",
                _snapshot.ProgressPercent);

    public double DownloadProgressPercent => _snapshot.ProgressPercent;

    public string ErrorText =>
        string.IsNullOrWhiteSpace(_snapshot.ErrorMessage)
            ? Loc.GetApp("Update.ErrorGeneric")
            : _snapshot.ErrorMessage;

    public bool HasReleaseNotes => ReleaseNoteSections.Count > 0;

    public bool ShowLoadingNotesSpinner => IsLoadingReleaseNotes && !IsChecking;

    public bool ShowNoNotesFallback => !IsLoadingReleaseNotes && !HasReleaseNotes && !IsError && !IsChecking;

    public string CheckingBodyText => Loc.GetApp("Update.Checking");

    public bool ShowBlockedByBuildCallout => IsReady && _isBlockedByActiveWork;

    public bool ShowTierBWarningCallout => (IsReady || IsAvailable || IsDownloadingOrVerifying) && _hasTierBImpact;

    public bool HasRunningUserSandboxes => RunningSandboxes.Count > 0;

    public bool ShowOtherUsersLine => IsReady && _hasOtherUsersRunningSandboxes;

    public bool ShowMaintenanceLine => IsReady && _hasActiveTemplateMaintenance;

    public bool ShowOfflineServiceLine => IsReady && !_isServiceConnected;

    public bool HasActiveSandboxOrMaintenanceImpact =>
        RunningSandboxes.Count > 0 || _hasOtherUsersRunningSandboxes || _hasActiveTemplateMaintenance;

    public bool ShowRunningImpactCallout =>
        IsReady
        && !_isBlockedByActiveWork
        && (HasActiveSandboxOrMaintenanceImpact || !_isServiceConnected);

    public bool HasPinnedSafetyCallout =>
        ShowBlockedByBuildCallout
        || ShowTierBWarningCallout
        || ShowRunningImpactCallout;

    public string RunningImpactTitle =>
        RunningSandboxes.Count == 1
            ? Loc.Instance.UpdateModalRunningSingleTitle
            : RunningSandboxes.Count > 1
                ? Loc.FormatApp("Update.ModalRunningMultiTitleFormat", RunningSandboxes.Count)
                : Loc.Instance.UpdateModalAdditionalImpactTitle;

    public bool ShowSkipButton => IsAvailable;

    public string SecondaryCloseButtonText =>
        IsDownloadingOrVerifying
            ? Loc.Instance.UpdateModalBackgroundDownload
            : Loc.Instance.UpdateModalLater;

    public bool ShowPrimaryActionButton => IsAvailable || IsReady || IsError;

    public string PrimaryActionButtonText => _snapshot.Phase switch
    {
        UpdatePhase.Available => Loc.Instance.UpdateDownloadAction,
        UpdatePhase.ReadyToRestart => HasActiveSandboxOrMaintenanceImpact
            ? Loc.Instance.UpdateModalCloseSandboxesAndUpdate
            : Loc.Instance.UpdateRestartAction,
        UpdatePhase.Error => Loc.Instance.UpdateRetryAction,
        _ => Loc.Instance.UpdateRestartAction,
    };

    public bool CanExecutePrimaryAction => _snapshot.Phase switch
    {
        UpdatePhase.Available => _isServiceConnected,
        UpdatePhase.ReadyToRestart => !_isBlockedByActiveWork,
        UpdatePhase.Error => true,
        _ => false,
    };

    public string? PrimaryActionDisabledTooltip
    {
        get
        {
            if (IsAvailable && !_isServiceConnected)
            {
                return Loc.Instance.UpdatePausedServiceOfflineTip;
            }

            if (IsReady && _isBlockedByActiveWork)
            {
                return Loc.Instance.UpdateBlockedByBuildMessage;
            }

            return null;
        }
    }

    internal void SyncState(
        UpdateStateSnapshot snapshot,
        bool isServiceConnected,
        bool hasTierBImpact,
        bool isBlockedByActiveWork,
        IReadOnlyList<RunningSandboxInfo> runningUserSandboxes,
        bool hasOtherUsersRunningSandboxes,
        bool hasActiveTemplateMaintenance)
    {
        _snapshot = snapshot;
        _isServiceConnected = isServiceConnected;
        _hasTierBImpact = hasTierBImpact;
        _isBlockedByActiveWork = isBlockedByActiveWork;
        _hasOtherUsersRunningSandboxes = hasOtherUsersRunningSandboxes;
        _hasActiveTemplateMaintenance = hasActiveTemplateMaintenance;

        ReconcileRunningSandboxes(runningUserSandboxes);
        RebuildReleaseNotesIfNeeded(force: false);
        NotifyAllPropertiesChanged();
    }

    internal void RefreshLocalizedText()
    {
        RebuildReleaseNotesIfNeeded(force: true);
        if (RunningSandboxes.Count > 0)
        {
            var refreshed = new List<UpdateRunningSandboxImpactItem>(RunningSandboxes.Count);
            for (int i = 0; i < RunningSandboxes.Count; i++)
            {
                UpdateRunningSandboxImpactItem existing = RunningSandboxes[i];
                refreshed.Add(new UpdateRunningSandboxImpactItem(existing.SandboxId, existing.Name, existing.LifecycleMode));
            }

            RunningSandboxes.Clear();
            for (int i = 0; i < refreshed.Count; i++)
            {
                RunningSandboxes.Add(refreshed[i]);
            }
        }

        NotifyAllPropertiesChanged();
    }

    [RelayCommand]
    private void Close()
    {
        _closeModal();
    }

    [RelayCommand]
    private void OpenGitHubRelease()
    {
        _openGitHubRelease();
    }

    [RelayCommand]
    private async Task SkipVersionAsync()
    {
        if (!IsAvailable)
        {
            return;
        }

        await _skipVersionAsync();
    }

    [RelayCommand]
    private async Task CancelDownloadAsync()
    {
        if (!IsDownloading)
        {
            return;
        }

        await _cancelDownloadAsync();
    }

    [RelayCommand]
    private async Task ExecutePrimaryActionAsync()
    {
        if (!CanExecutePrimaryAction)
        {
            return;
        }

        switch (_snapshot.Phase)
        {
            case UpdatePhase.Available:
                await _downloadAsync();
                break;

            case UpdatePhase.ReadyToRestart:
                await _restartAndUpdateAsync();
                break;

            case UpdatePhase.Error:
                await _retryCheckAsync();
                break;
        }
    }

    private void ReconcileRunningSandboxes(IReadOnlyList<RunningSandboxInfo> latest)
    {
        bool same = RunningSandboxes.Count == latest.Count;
        if (same)
        {
            for (int i = 0; i < latest.Count; i++)
            {
                UpdateRunningSandboxImpactItem cur = RunningSandboxes[i];
                RunningSandboxInfo incoming = latest[i];
                if (!string.Equals(cur.SandboxId, incoming.SandboxId, StringComparison.OrdinalIgnoreCase)
                    || !string.Equals(cur.Name, incoming.Name, StringComparison.Ordinal)
                    || cur.LifecycleMode != incoming.LifecycleMode)
                {
                    same = false;
                    break;
                }
            }
        }

        if (same)
        {
            return;
        }

        RunningSandboxes.Clear();
        for (int i = 0; i < latest.Count; i++)
        {
            RunningSandboxInfo item = latest[i];
            RunningSandboxes.Add(new UpdateRunningSandboxImpactItem(item.SandboxId, item.Name, item.LifecycleMode));
        }
    }

    private void RebuildReleaseNotesIfNeeded(bool force)
    {
        string? raw = _snapshot.ReleaseNotes;
        string lang = SandvisorLocalizer.EffectiveLanguage;
        if (!force
            && string.Equals(_parsedNotesSource, raw, StringComparison.Ordinal)
            && string.Equals(_parsedNotesLanguage, lang, StringComparison.Ordinal))
        {
            return;
        }

        _parsedNotesSource = raw;
        _parsedNotesLanguage = lang;

        ReleaseNoteSections.Clear();
        ReleaseNotesDocument doc = UpdateReleaseNotesParser.Parse(raw);
        for (int i = 0; i < doc.Sections.Count; i++)
        {
            ReleaseNotesSection section = doc.Sections[i];
            var items = new List<UpdateReleaseNoteItemViewModel>(section.Items.Count);
            for (int j = 0; j < section.Items.Count; j++)
            {
                ReleaseNotesEntry entry = section.Items[j];
                items.Add(new UpdateReleaseNoteItemViewModel(entry.Text, entry.PrReferences));
            }

            ReleaseNoteSections.Add(new UpdateReleaseNoteSectionViewModel(
                ResolveSectionIcon(section.Kind),
                ResolveSectionTitle(section),
                items));
        }
    }

    private static IconKind ResolveSectionIcon(ReleaseNotesSectionKind kind)
    {
        return kind switch
        {
            ReleaseNotesSectionKind.Added => IconKind.Sparkles,
            ReleaseNotesSectionKind.Changed => IconKind.Zap,
            ReleaseNotesSectionKind.Performance => IconKind.Activity,
            ReleaseNotesSectionKind.Fixed => IconKind.Wrench,
            ReleaseNotesSectionKind.Security => IconKind.Shield,
            _ => IconKind.FileText,
        };
    }

    private static string ResolveSectionTitle(ReleaseNotesSection section)
    {
        return section.Kind switch
        {
            ReleaseNotesSectionKind.Added => Loc.GetApp("Update.NotesSectionAdded"),
            ReleaseNotesSectionKind.Changed => Loc.GetApp("Update.NotesSectionChanged"),
            ReleaseNotesSectionKind.Performance => Loc.GetApp("Update.NotesSectionPerformance"),
            ReleaseNotesSectionKind.Fixed => Loc.GetApp("Update.NotesSectionFixed"),
            ReleaseNotesSectionKind.Security => Loc.GetApp("Update.NotesSectionSecurity"),
            _ => !string.IsNullOrWhiteSpace(section.CustomTitle)
                ? section.CustomTitle
                : Loc.GetApp("Update.NotesSectionGeneral"),
        };
    }

    private static CultureInfo ResolveDisplayCulture()
    {
        try
        {
            return CultureInfo.GetCultureInfo(SandvisorLocalizer.EffectiveLanguage);
        }
        catch (CultureNotFoundException)
        {
            return CultureInfo.CurrentCulture;
        }
    }

    private void NotifyAllPropertiesChanged()
    {
        OnPropertyChanged(nameof(IsChecking));
        OnPropertyChanged(nameof(IsAvailable));
        OnPropertyChanged(nameof(IsDownloading));
        OnPropertyChanged(nameof(IsVerifying));
        OnPropertyChanged(nameof(IsDownloadingOrVerifying));
        OnPropertyChanged(nameof(IsReady));
        OnPropertyChanged(nameof(IsError));
        OnPropertyChanged(nameof(ShowHeaderCheckingSpinner));
        OnPropertyChanged(nameof(ShowHeaderReadyIcon));
        OnPropertyChanged(nameof(ShowHeaderDownloadIcon));
        OnPropertyChanged(nameof(ShowHeaderErrorIcon));
        OnPropertyChanged(nameof(HeaderTitle));
        OnPropertyChanged(nameof(CheckingBodyText));
        OnPropertyChanged(nameof(ShowLoadingNotesSpinner));
        OnPropertyChanged(nameof(IsPrerelease));
        OnPropertyChanged(nameof(HasTargetVersion));
        OnPropertyChanged(nameof(CurrentVersionText));
        OnPropertyChanged(nameof(TargetVersionText));
        OnPropertyChanged(nameof(HasPublishedDate));
        OnPropertyChanged(nameof(PublishedDateText));
        OnPropertyChanged(nameof(HasFileSize));
        OnPropertyChanged(nameof(FileSizeText));
        OnPropertyChanged(nameof(HasPauseBadge));
        OnPropertyChanged(nameof(PauseBadgeText));
        OnPropertyChanged(nameof(PauseBadgeTooltip));
        OnPropertyChanged(nameof(DownloadingSummaryText));
        OnPropertyChanged(nameof(DownloadProgressPercent));
        OnPropertyChanged(nameof(ErrorText));
        OnPropertyChanged(nameof(HasReleaseNotes));
        OnPropertyChanged(nameof(ShowNoNotesFallback));
        OnPropertyChanged(nameof(ShowBlockedByBuildCallout));
        OnPropertyChanged(nameof(ShowTierBWarningCallout));
        OnPropertyChanged(nameof(HasRunningUserSandboxes));
        OnPropertyChanged(nameof(ShowOtherUsersLine));
        OnPropertyChanged(nameof(ShowMaintenanceLine));
        OnPropertyChanged(nameof(ShowOfflineServiceLine));
        OnPropertyChanged(nameof(HasActiveSandboxOrMaintenanceImpact));
        OnPropertyChanged(nameof(ShowRunningImpactCallout));
        OnPropertyChanged(nameof(HasPinnedSafetyCallout));
        OnPropertyChanged(nameof(RunningImpactTitle));
        OnPropertyChanged(nameof(ShowSkipButton));
        OnPropertyChanged(nameof(SecondaryCloseButtonText));
        OnPropertyChanged(nameof(ShowPrimaryActionButton));
        OnPropertyChanged(nameof(PrimaryActionButtonText));
        OnPropertyChanged(nameof(CanExecutePrimaryAction));
        OnPropertyChanged(nameof(PrimaryActionDisabledTooltip));
    }
}
