using System.Globalization;
using System.Reflection;
using CommunityToolkit.Mvvm.Input;
using Sandvisor.App.Localization;
using Sandvisor.Core.Models;

namespace Sandvisor.App.ViewModels;

public sealed partial class SettingsViewModel
{
    private UpdateStateSnapshot _updateSnapshot = new(
        Phase: UpdatePhase.Idle,
        Channel: UpdateChannel.Stable,
        AutoCheckEnabled: true,
        AutoDownloadEnabled: true,
        CurrentVersion: ResolveCurrentVersionNumber());
    private bool _updateHasTierBImpact;
    private bool _suppressUpdatePrefCallbacks;

    public event Func<Task>? RequestCheckForUpdates;

    public event Func<Task>? RequestDownloadUpdate;

    public event Func<Task>? RequestCancelUpdateDownload;

    public event Func<Task>? RequestSkipUpdate;

    public event Func<Task>? RequestRestartToUpdate;

    public event Action? RequestOpenUpdateReleaseNotes;

    public event Action? RequestOpenReleasesPage;

    public event Func<UpdateChannel?, bool?, bool?, Task>? RequestUpdatePreferencesChanged;

    internal static string ResolveCurrentVersionNumber()
    {
        string formatted = ResolveAppVersionDisplay();
        return formatted.StartsWith('v') || formatted.StartsWith('V') ? formatted[1..] : formatted;
    }

    internal void ApplyUpdateSnapshot(UpdateStateSnapshot snapshot, bool hasTierBImpact)
    {
        _updateSnapshot = snapshot;
        _updateHasTierBImpact = hasTierBImpact;
        _suppressUpdatePrefCallbacks = true;
        try
        {
            OnUpdateSnapshotPropertiesChanged();
            if (HasSearchQuery)
            {
                ApplySearchFilter();
            }
        }
        finally
        {
            _suppressUpdatePrefCallbacks = false;
        }
    }

    internal void RefreshUpdateLocalizedText()
    {
        OnUpdateSnapshotPropertiesChanged();
    }

    public bool IsUpdateChannelStable => _updateSnapshot.Channel == UpdateChannel.Stable;

    public bool IsUpdateChannelPrerelease => _updateSnapshot.Channel == UpdateChannel.Prerelease;

    public bool CanSwitchUpdateChannel =>
        _updateSnapshot.Phase is not UpdatePhase.DisabledUnsupported
            and not UpdatePhase.Verifying
            and not UpdatePhase.Applying;

    public bool AutoCheckForUpdates
    {
        get => _updateSnapshot.AutoCheckEnabled;
        set
        {
            if (_suppressUpdatePrefCallbacks || _updateSnapshot.AutoCheckEnabled == value)
            {
                return;
            }

            _updateSnapshot = _updateSnapshot with { AutoCheckEnabled = value };
            OnPropertyChanged();
            OnPropertyChanged(nameof(CanToggleAutoDownloadUpdates));
            _ = RequestUpdatePreferencesChanged?.Invoke(null, value, null);
        }
    }

    public bool AutoDownloadUpdates
    {
        get => _updateSnapshot.AutoDownloadEnabled;
        set
        {
            if (_suppressUpdatePrefCallbacks || _updateSnapshot.AutoDownloadEnabled == value)
            {
                return;
            }

            _updateSnapshot = _updateSnapshot with { AutoDownloadEnabled = value };
            OnPropertyChanged();
            _ = RequestUpdatePreferencesChanged?.Invoke(null, null, value);
        }
    }

    public bool CanToggleAutoCheckUpdates => _updateSnapshot.Phase != UpdatePhase.DisabledUnsupported;

    public bool CanToggleAutoDownloadUpdates =>
        _updateSnapshot.Phase != UpdatePhase.DisabledUnsupported && _updateSnapshot.AutoCheckEnabled;

    // ---------- Row 1 Direct State Presentation (Zero Repetition) ----------

    public bool IsSettingsUpdateChecking => _updateSnapshot.Phase == UpdatePhase.Checking;

    public bool IsSettingsUpdateAvailable => _updateSnapshot.Phase == UpdatePhase.Available;

    public bool IsSettingsUpdateDownloading => _updateSnapshot.Phase is UpdatePhase.Downloading or UpdatePhase.Verifying;

    public bool IsSettingsUpdateVerifying => _updateSnapshot.Phase == UpdatePhase.Verifying;

    public bool IsSettingsUpdateReady => _updateSnapshot.Phase == UpdatePhase.ReadyToRestart;

    public bool IsSettingsUpdateDisabled => _updateSnapshot.Phase == UpdatePhase.DisabledUnsupported;

    public bool IsSettingsUpdateError => _updateSnapshot.Phase == UpdatePhase.Error;

    public bool IsSettingsUpdateChannelAhead => _updateSnapshot.Phase == UpdatePhase.ChannelAheadOfStable;

    public bool IsSettingsUpdateUpToDate =>
        _updateSnapshot.Phase is UpdatePhase.Idle or UpdatePhase.UpToDate;

    public bool ShowSettingsUpdateCheckButton =>
        IsSettingsUpdateUpToDate || IsSettingsUpdateChannelAhead || IsSettingsUpdateChecking || IsSettingsUpdateDisabled || IsSettingsUpdateError;

    public bool CanClickSettingsCheckButton =>
        !IsSettingsUpdateChecking && !IsSettingsUpdateDisabled;

    public string SettingsUpdateCheckButtonText =>
        IsSettingsUpdateChecking
            ? Loc.Instance.UpdateCheckingButton
            : IsSettingsUpdateError
                ? Loc.Instance.UpdateRetryAction
                : Loc.Instance.UpdateCheckNow;

    public bool CanClickSettingsDownloadButton => IsServiceConnected && IsSettingsUpdateAvailable;

    public bool CanCancelSettingsDownload => _updateSnapshot.Phase == UpdatePhase.Downloading;

    public string SettingsUpdateTargetVersion =>
        string.IsNullOrWhiteSpace(_updateSnapshot.TargetVersion) ? string.Empty : $"v{_updateSnapshot.TargetVersion}";

    public bool SettingsUpdateTargetIsPrerelease =>
        _updateSnapshot.TargetIsPrerelease
        && _updateSnapshot.Phase is UpdatePhase.Available
            or UpdatePhase.Downloading
            or UpdatePhase.Verifying
            or UpdatePhase.ReadyToRestart;

    public string SettingsUpdatePrimaryTitle => _updateSnapshot.Phase switch
    {
        UpdatePhase.Checking => Loc.GetApp("Update.Checking"),
        UpdatePhase.Available => SettingsUpdateTargetVersion,
        UpdatePhase.Downloading => Loc.FormatApp("Update.DownloadingTitleFormat", SettingsUpdateTargetVersion),
        UpdatePhase.Verifying or UpdatePhase.Applying => Loc.GetApp("Update.VerifyingStatus"),
        UpdatePhase.ReadyToRestart => Loc.FormatApp("Update.ReadySettingsFormat", SettingsUpdateTargetVersion),
        UpdatePhase.DisabledUnsupported => Loc.GetApp("Update.DisabledLabel"),
        UpdatePhase.Error => string.IsNullOrWhiteSpace(_updateSnapshot.ErrorMessage)
            ? Loc.GetApp("Update.ErrorGeneric")
            : _updateSnapshot.ErrorMessage,
        _ => Loc.GetApp("Update.UpToDate"),
    };

    public bool ShowSettingsUpdateLastChecked =>
        IsSettingsUpdateUpToDate && _updateSnapshot.LastCheckedUtc.HasValue && !_updateSnapshot.BlockedByMinWindowsBuild;

    public string SettingsUpdateLastCheckedText
    {
        get
        {
            if (!_updateSnapshot.LastCheckedUtc.HasValue)
            {
                return string.Empty;
            }

            DateTime local = _updateSnapshot.LastCheckedUtc.Value.ToLocalTime().DateTime;
            string formatted = local.Date == DateTime.Today
                ? local.ToString("HH:mm", CultureInfo.CurrentCulture)
                : local.ToString("g", CultureInfo.CurrentCulture);
            return Loc.FormatApp("Update.LastCheckedFormat", formatted);
        }
    }

    public bool ShowSettingsUpdateMinWindowsBlocked =>
        IsSettingsUpdateUpToDate && _updateSnapshot.BlockedByMinWindowsBuild && !string.IsNullOrWhiteSpace(_updateSnapshot.TargetVersion);

    public string SettingsUpdateMinWindowsBlockedText =>
        Loc.FormatApp("Update.MinWindowsBlockedFormat", SettingsUpdateTargetVersion);

    public string SettingsUpdateAvailableSizeText => MainViewModel.FormatUpdateBytes(_updateSnapshot.FileSizeBytes);

    public string SettingsUpdateDownloadStatsText =>
        _updateSnapshot.Phase == UpdatePhase.Verifying
            ? string.Empty
            : $"{MainViewModel.FormatUpdateBytes(_updateSnapshot.DownloadedBytes)} / {MainViewModel.FormatUpdateBytes(_updateSnapshot.FileSizeBytes)} ({_updateSnapshot.ProgressPercent}%)";

    public double SettingsUpdateDownloadProgress => _updateSnapshot.ProgressPercent;

    public string SettingsUpdateChannelAheadSubText => Loc.GetApp("Update.ChannelAheadSub");

    public string SettingsUpdateChannelAheadTipText => Loc.FormatApp(
        "Update.ChannelAheadTipFormat",
        $"v{_updateSnapshot.CurrentVersion}",
        string.IsNullOrWhiteSpace(_updateSnapshot.StableChannelLatestVersion)
            ? string.Empty
            : $"v{_updateSnapshot.StableChannelLatestVersion}");

    public bool ShowSettingsUpdateTierBWarning => IsSettingsUpdateReady && _updateHasTierBImpact;

    // ---------- Settings Update Commands ----------

    [RelayCommand]
    private void SetUpdateChannelStable()
    {
        if (!CanSwitchUpdateChannel || IsUpdateChannelStable)
        {
            return;
        }

        _ = RequestUpdatePreferencesChanged?.Invoke(UpdateChannel.Stable, null, null);
    }

    [RelayCommand]
    private void SetUpdateChannelPrerelease()
    {
        if (!CanSwitchUpdateChannel || IsUpdateChannelPrerelease)
        {
            return;
        }

        _ = RequestUpdatePreferencesChanged?.Invoke(UpdateChannel.Prerelease, null, null);
    }

    [RelayCommand]
    private async Task CheckForUpdatesFromSettingsAsync()
    {
        if (RequestCheckForUpdates is not null)
        {
            await RequestCheckForUpdates.Invoke();
        }
    }

    [RelayCommand]
    private async Task DownloadUpdateFromSettingsAsync()
    {
        if (RequestDownloadUpdate is not null)
        {
            await RequestDownloadUpdate.Invoke();
        }
    }

    [RelayCommand]
    private async Task CancelUpdateDownloadFromSettingsAsync()
    {
        if (RequestCancelUpdateDownload is not null)
        {
            await RequestCancelUpdateDownload.Invoke();
        }
    }

    [RelayCommand]
    private async Task SkipUpdateFromSettingsAsync()
    {
        if (RequestSkipUpdate is not null)
        {
            await RequestSkipUpdate.Invoke();
        }
    }

    [RelayCommand]
    private async Task RestartToUpdateFromSettingsAsync()
    {
        if (RequestRestartToUpdate is not null)
        {
            await RequestRestartToUpdate.Invoke();
        }
    }

    [RelayCommand]
    private void OpenUpdateReleaseNotesFromSettings()
    {
        RequestOpenUpdateReleaseNotes?.Invoke();
    }

    [RelayCommand]
    private void OpenReleasesPageFromSettings()
    {
        RequestOpenReleasesPage?.Invoke();
    }

    private void OnUpdateSnapshotPropertiesChanged()
    {
        OnPropertyChanged(nameof(IsUpdateChannelStable));
        OnPropertyChanged(nameof(IsUpdateChannelPrerelease));
        OnPropertyChanged(nameof(CanSwitchUpdateChannel));
        OnPropertyChanged(nameof(AutoCheckForUpdates));
        OnPropertyChanged(nameof(AutoDownloadUpdates));
        OnPropertyChanged(nameof(CanToggleAutoCheckUpdates));
        OnPropertyChanged(nameof(CanToggleAutoDownloadUpdates));
        OnPropertyChanged(nameof(IsSettingsUpdateChecking));
        OnPropertyChanged(nameof(IsSettingsUpdateAvailable));
        OnPropertyChanged(nameof(IsSettingsUpdateDownloading));
        OnPropertyChanged(nameof(IsSettingsUpdateVerifying));
        OnPropertyChanged(nameof(IsSettingsUpdateReady));
        OnPropertyChanged(nameof(IsSettingsUpdateDisabled));
        OnPropertyChanged(nameof(IsSettingsUpdateError));
        OnPropertyChanged(nameof(IsSettingsUpdateChannelAhead));
        OnPropertyChanged(nameof(IsSettingsUpdateUpToDate));
        OnPropertyChanged(nameof(ShowSettingsUpdateCheckButton));
        OnPropertyChanged(nameof(CanClickSettingsCheckButton));
        OnPropertyChanged(nameof(SettingsUpdateCheckButtonText));
        OnPropertyChanged(nameof(CanClickSettingsDownloadButton));
        OnPropertyChanged(nameof(CanCancelSettingsDownload));
        OnPropertyChanged(nameof(SettingsUpdateTargetVersion));
        OnPropertyChanged(nameof(SettingsUpdateTargetIsPrerelease));
        OnPropertyChanged(nameof(SettingsUpdatePrimaryTitle));
        OnPropertyChanged(nameof(ShowSettingsUpdateLastChecked));
        OnPropertyChanged(nameof(SettingsUpdateLastCheckedText));
        OnPropertyChanged(nameof(ShowSettingsUpdateMinWindowsBlocked));
        OnPropertyChanged(nameof(SettingsUpdateMinWindowsBlockedText));
        OnPropertyChanged(nameof(SettingsUpdateAvailableSizeText));
        OnPropertyChanged(nameof(SettingsUpdateDownloadStatsText));
        OnPropertyChanged(nameof(SettingsUpdateDownloadProgress));
        OnPropertyChanged(nameof(SettingsUpdateChannelAheadSubText));
        OnPropertyChanged(nameof(SettingsUpdateChannelAheadTipText));
        OnPropertyChanged(nameof(ShowSettingsUpdateTierBWarning));
    }
}
