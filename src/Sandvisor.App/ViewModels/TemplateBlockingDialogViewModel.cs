using System.Collections.ObjectModel;
using System.Security.Principal;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using Sandvisor.App.Localization;
using Sandvisor.App.Services;
using Sandvisor.Core.Diagnostics;
using Sandvisor.Core.Models;
using Sandvisor.Core.Protocols;
using Sandvisor.UI.Controls;

namespace Sandvisor.App.ViewModels;

public enum TemplateBlockingKind
{
    None = 0,
    EphemeralOnly = 1,
    PersistentOnly = 2,
    Mixed = 3,
    Protected = 4,
}

public enum TemplateBlockingChoice
{
    Clone = 0,
    Clean = 1,
}

public enum TemplateBlockingSandboxStatus
{
    Running = 0,
    Draining = 1,
    Starting = 2,
    SavedState = 3,
    Stopped = 4,
    ForensicHold = 5,
    OtherUser = 6,
}

public sealed partial class TemplateBlockingSandboxItem : ObservableObject
{
    public TemplateBlockingSandboxItem(
        string sandboxId,
        string name,
        bool isPersistent,
        TemplateBlockingSandboxStatus status,
        bool canClear,
        long? diskSizeBytes = null,
        int snapshotCount = 0,
        string? boundAppName = null)
    {
        SandboxId = sandboxId;
        Name = name;
        IsPersistent = isPersistent;
        Status = status;
        CanClear = canClear;
        DiskSizeBytes = diskSizeBytes;
        SnapshotCount = snapshotCount;
        BoundAppName = boundAppName;
    }

    public string SandboxId { get; }

    [ObservableProperty]
    public partial string Name { get; set; }

    public bool IsPersistent { get; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsDotGreen))]
    [NotifyPropertyChangedFor(nameof(IsDotBlue))]
    [NotifyPropertyChangedFor(nameof(IsDotWarn))]
    [NotifyPropertyChangedFor(nameof(IsDotOff))]
    [NotifyPropertyChangedFor(nameof(IsLockStatus))]
    [NotifyPropertyChangedFor(nameof(ShowStatusDot))]
    [NotifyPropertyChangedFor(nameof(StatusBadgeText))]
    [NotifyPropertyChangedFor(nameof(IsWarnBadge))]
    [NotifyPropertyChangedFor(nameof(IsNeutralBadge))]
    [NotifyPropertyChangedFor(nameof(DetailText))]
    [NotifyPropertyChangedFor(nameof(HasDetailText))]
    public partial TemplateBlockingSandboxStatus Status { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsLockStatus))]
    [NotifyPropertyChangedFor(nameof(ShowStatusDot))]
    [NotifyPropertyChangedFor(nameof(DetailText))]
    [NotifyPropertyChangedFor(nameof(HasDetailText))]
    public partial bool CanClear { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(DetailText))]
    [NotifyPropertyChangedFor(nameof(HasDetailText))]
    public partial long? DiskSizeBytes { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(DetailText))]
    [NotifyPropertyChangedFor(nameof(HasDetailText))]
    public partial int SnapshotCount { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(DetailText))]
    [NotifyPropertyChangedFor(nameof(HasDetailText))]
    public partial string? BoundAppName { get; set; }

    public bool IsLockStatus => !CanClear || Status is TemplateBlockingSandboxStatus.ForensicHold or TemplateBlockingSandboxStatus.OtherUser;

    public bool ShowStatusDot => !IsLockStatus;

    public bool IsDotGreen => ShowStatusDot && Status == TemplateBlockingSandboxStatus.Running;

    public bool IsDotBlue => ShowStatusDot && Status is TemplateBlockingSandboxStatus.Draining or TemplateBlockingSandboxStatus.Starting;

    public bool IsDotWarn => ShowStatusDot && Status == TemplateBlockingSandboxStatus.SavedState;

    public bool IsDotOff => ShowStatusDot && Status == TemplateBlockingSandboxStatus.Stopped;

    public bool IsWarnBadge => IsPersistent || Status is TemplateBlockingSandboxStatus.ForensicHold or TemplateBlockingSandboxStatus.OtherUser;

    public bool IsNeutralBadge => !IsWarnBadge;

    public string CompactKindText => IsPersistent
        ? Loc.Instance.TemplateBlockingKindPersistentShort
        : Loc.Instance.TemplateBlockingKindEphemeralShort;

    public string StatusBadgeText => (IsPersistent, Status) switch
    {
        (false, TemplateBlockingSandboxStatus.Running) => Loc.Instance.TemplateBlockingStatusEphemeralRunning,
        (false, TemplateBlockingSandboxStatus.Draining) => Loc.Instance.TemplateBlockingStatusEphemeralCleaning,
        (false, TemplateBlockingSandboxStatus.Starting) => Loc.Instance.TemplateBlockingStatusEphemeralStarting,
        (false, TemplateBlockingSandboxStatus.ForensicHold) => Loc.Instance.TemplateBlockingStatusEphemeralForensic,
        (true, TemplateBlockingSandboxStatus.Running) => Loc.Instance.TemplateBlockingStatusPersistentRunning,
        (true, TemplateBlockingSandboxStatus.SavedState) => Loc.Instance.TemplateBlockingStatusPersistentSaved,
        (true, TemplateBlockingSandboxStatus.ForensicHold) => Loc.Instance.TemplateBlockingStatusPersistentForensic,
        (true, TemplateBlockingSandboxStatus.OtherUser) => Loc.Instance.TemplateBlockingStatusPersistentOtherUser,
        _ => Loc.Instance.TemplateBlockingStatusPersistentStopped,
    };

    public string DetailText
    {
        get
        {
            if (Status == TemplateBlockingSandboxStatus.ForensicHold)
            {
                return Loc.Instance.TemplateBlockingReasonForensicHold;
            }

            if (Status == TemplateBlockingSandboxStatus.OtherUser)
            {
                return Loc.Instance.TemplateBlockingReasonOtherUser;
            }

            List<string> parts = [];
            if (DiskSizeBytes is > 0)
            {
                parts.Add(HostPrerequisiteEvaluator.FormatBytes((ulong)DiskSizeBytes.Value));
            }

            if (!string.IsNullOrWhiteSpace(BoundAppName))
            {
                parts.Add(Loc.FormatApp("TemplateBlocking.MetaBoundAppFormat", BoundAppName));
            }

            if (SnapshotCount > 0)
            {
                parts.Add(Loc.FormatApp("TemplateBlocking.MetaSnapshotsFormat", SnapshotCount));
            }

            return parts.Count > 0 ? string.Join(Loc.Instance.TemplateBlockingMetaSeparator, parts) : string.Empty;
        }
    }

    public bool HasDetailText => !string.IsNullOrWhiteSpace(DetailText);

    public void RefreshLocalizedText()
    {
        OnPropertyChanged(nameof(CompactKindText));
        OnPropertyChanged(nameof(StatusBadgeText));
        OnPropertyChanged(nameof(DetailText));
        OnPropertyChanged(nameof(HasDetailText));
    }
}

public sealed record TemplateBlockingResolution(
    bool CloneTemplate,
    string? CloneTemplateName);

public sealed partial class TemplateBlockingDialogViewModel : ObservableObject
{
    private static readonly Lazy<string?> s_currentUserSid = new(ResolveCurrentUserSid);

    internal static string? CurrentUserSid => s_currentUserSid.Value;

    private readonly ISandvisorBackendClient _backend;
    private readonly Func<Task> _refreshStateAsync;
    private readonly Func<(SandvisorStateDocument? State, IReadOnlyList<RunningSandboxInfo> Running)> _getCurrentSnapshot;
    private readonly Action<string, string, ToastSeverity> _showToast;
    private readonly Func<string?> _currentUserSidProvider;

    private Func<TemplateBlockingResolution, Task>? _onResolvedAsync;
    private string _templateId = string.Empty;
    private Func<string>? _actionSubjectProvider;

    public TemplateBlockingDialogViewModel(
        ISandvisorBackendClient backend,
        Func<Task> refreshStateAsync,
        Func<(SandvisorStateDocument? State, IReadOnlyList<RunningSandboxInfo> Running)> getCurrentSnapshot,
        Action<string, string, ToastSeverity> showToast,
        Func<string?>? currentUserSidProvider = null)
    {
        ArgumentNullException.ThrowIfNull(backend);
        ArgumentNullException.ThrowIfNull(refreshStateAsync);
        ArgumentNullException.ThrowIfNull(getCurrentSnapshot);
        ArgumentNullException.ThrowIfNull(showToast);

        _backend = backend;
        _refreshStateAsync = refreshStateAsync;
        _getCurrentSnapshot = getCurrentSnapshot;
        _showToast = showToast;
        _currentUserSidProvider = currentUserSidProvider ?? (() => s_currentUserSid.Value);
    }

    public ObservableCollection<TemplateBlockingSandboxItem> BlockingSandboxes { get; } = [];

    public string TemplateId => _templateId;

    [ObservableProperty]
    public partial bool IsOpen { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HeaderTitle))]
    [NotifyPropertyChangedFor(nameof(CloneCardDescription))]
    [NotifyPropertyChangedFor(nameof(CleanCardDescription))]
    [NotifyPropertyChangedFor(nameof(ReleasedNoticeText))]
    public partial string TemplateName { get; set; } = string.Empty;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasRemainingBlockers))]
    [NotifyPropertyChangedFor(nameof(HasNoRemainingBlockers))]
    [NotifyPropertyChangedFor(nameof(HeaderTitle))]
    [NotifyPropertyChangedFor(nameof(HeaderSubtitle))]
    [NotifyPropertyChangedFor(nameof(CanSelectClean))]
    [NotifyPropertyChangedFor(nameof(CleanDisabledTooltip))]
    [NotifyPropertyChangedFor(nameof(IsCloneSelected))]
    [NotifyPropertyChangedFor(nameof(IsCleanSelected))]
    [NotifyPropertyChangedFor(nameof(IsCleanDangerSelected))]
    [NotifyPropertyChangedFor(nameof(IsCloneRecommended))]
    [NotifyPropertyChangedFor(nameof(IsCleanRecommended))]
    [NotifyPropertyChangedFor(nameof(ShowCleanIrreversibleBadge))]
    [NotifyPropertyChangedFor(nameof(CleanCardIconKind))]
    [NotifyPropertyChangedFor(nameof(CleanCardTitle))]
    [NotifyPropertyChangedFor(nameof(CleanCardDescription))]
    [NotifyPropertyChangedFor(nameof(ShowCloneNamePanel))]
    [NotifyPropertyChangedFor(nameof(ShowDangerAckPanel))]
    [NotifyPropertyChangedFor(nameof(DangerAckCheckboxLabel))]
    [NotifyPropertyChangedFor(nameof(ShowPrimaryNormalButton))]
    [NotifyPropertyChangedFor(nameof(ShowPrimaryDangerButton))]
    [NotifyPropertyChangedFor(nameof(PrimaryActionLabel))]
    [NotifyPropertyChangedFor(nameof(CanConfirm))]
    public partial TemplateBlockingKind BlockingKind { get; set; } = TemplateBlockingKind.None;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsCloneSelected))]
    [NotifyPropertyChangedFor(nameof(IsCleanSelected))]
    [NotifyPropertyChangedFor(nameof(IsCleanDangerSelected))]
    [NotifyPropertyChangedFor(nameof(ShowCloneNamePanel))]
    [NotifyPropertyChangedFor(nameof(ShowDangerAckPanel))]
    [NotifyPropertyChangedFor(nameof(ShowPrimaryNormalButton))]
    [NotifyPropertyChangedFor(nameof(ShowPrimaryDangerButton))]
    [NotifyPropertyChangedFor(nameof(PrimaryActionLabel))]
    [NotifyPropertyChangedFor(nameof(CanConfirm))]
    public partial TemplateBlockingChoice SelectedChoice { get; set; } = TemplateBlockingChoice.Clone;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(CanConfirm))]
    public partial string CloneTemplateName { get; set; } = string.Empty;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(CanConfirm))]
    public partial bool DangerAcknowledged { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(DetailsToggleLabel))]
    [NotifyPropertyChangedFor(nameof(DetailsToggleIconKind))]
    public partial bool IsDetailsExpanded { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(CanClose))]
    [NotifyPropertyChangedFor(nameof(CanConfirm))]
    [NotifyPropertyChangedFor(nameof(CanSelectClean))]
    [NotifyPropertyChangedFor(nameof(PrimaryActionLabel))]
    public partial bool IsBusy { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasError))]
    public partial string? ErrorMessage { get; set; }

    public bool HasRemainingBlockers => BlockingKind != TemplateBlockingKind.None && BlockingSandboxes.Count > 0;

    public bool HasNoRemainingBlockers => !HasRemainingBlockers;

    public bool HasError => !string.IsNullOrWhiteSpace(ErrorMessage);

    public bool CanClose => !IsBusy;

    public bool CanSelectClean => !IsBusy && HasRemainingBlockers && BlockingKind != TemplateBlockingKind.Protected;

    public string? CleanDisabledTooltip => BlockingKind == TemplateBlockingKind.Protected
        ? Loc.Instance.TemplateBlockingCleanProtectedTooltip
        : null;

    public bool IsCloneSelected => HasRemainingBlockers
        && (SelectedChoice == TemplateBlockingChoice.Clone || BlockingKind == TemplateBlockingKind.Protected);

    public bool IsCleanSelected => HasRemainingBlockers
        && BlockingKind != TemplateBlockingKind.Protected
        && SelectedChoice == TemplateBlockingChoice.Clean;

    public bool IsCleanDangerSelected => IsCleanSelected && HasPersistentBlockers;

    public bool HasPersistentBlockers => CountClearablePersistent() > 0;

    public bool IsCloneRecommended => HasRemainingBlockers && BlockingKind != TemplateBlockingKind.EphemeralOnly;

    public bool IsCleanRecommended => BlockingKind == TemplateBlockingKind.EphemeralOnly;

    public bool ShowCleanIrreversibleBadge => BlockingKind is TemplateBlockingKind.PersistentOnly or TemplateBlockingKind.Mixed;

    public IconKind CleanCardIconKind => BlockingKind switch
    {
        TemplateBlockingKind.EphemeralOnly => IconKind.Power,
        TemplateBlockingKind.Protected => IconKind.Lock,
        _ => IconKind.Trash,
    };

    public string HeaderTitle => HasNoRemainingBlockers
        ? Loc.FormatApp("TemplateBlocking.TitleReleasedFormat", TemplateName)
        : Loc.FormatApp("TemplateBlocking.TitleFormat", TemplateName);

    public string HeaderSubtitle => HasNoRemainingBlockers
        ? Loc.Instance.TemplateBlockingSubtitleReleased
        : Loc.FormatApp("TemplateBlocking.SubtitleFormat", BlockingSandboxes.Count);

    public string ReleasedNoticeText => Loc.FormatApp("TemplateBlocking.ReleasedNoticeFormat", TemplateName);

    public string DetailsToggleLabel => IsDetailsExpanded
        ? Loc.Instance.TemplateBlockingHideDetails
        : Loc.Instance.TemplateBlockingShowDetails;

    public IconKind DetailsToggleIconKind => IsDetailsExpanded
        ? IconKind.ChevronDown
        : IconKind.ChevronRight;

    public string CloneCardDescription
    {
        get
        {
            string subject = _actionSubjectProvider?.Invoke()?.Trim() ?? string.Empty;
            return string.IsNullOrWhiteSpace(subject)
                ? Loc.FormatApp("TemplateBlocking.CloneDescGenericFormat", TemplateName)
                : Loc.FormatApp("TemplateBlocking.CloneDescFormat", TemplateName, subject);
        }
    }

    public string CleanCardTitle => BlockingKind switch
    {
        TemplateBlockingKind.EphemeralOnly => Loc.Instance.TemplateBlockingCleanTitleEphemeral,
        TemplateBlockingKind.Protected => Loc.Instance.TemplateBlockingCleanTitleProtected,
        TemplateBlockingKind.Mixed => Loc.Instance.TemplateBlockingCleanTitleMixed,
        _ => Loc.Instance.TemplateBlockingCleanTitlePersistent,
    };

    public string CleanCardDescription
    {
        get
        {
            int ephemeralCount = CountClearableEphemeral();
            int persistentCount = CountClearablePersistent();
            int protectedCount = CountProtected();
            return BlockingKind switch
            {
                TemplateBlockingKind.EphemeralOnly => Loc.FormatApp(
                    "TemplateBlocking.CleanDescEphemeralFormat",
                    ephemeralCount,
                    TemplateName),
                TemplateBlockingKind.Protected => Loc.FormatApp(
                    "TemplateBlocking.CleanDescProtectedFormat",
                    protectedCount),
                TemplateBlockingKind.Mixed => Loc.FormatApp(
                    "TemplateBlocking.CleanDescMixedFormat",
                    ephemeralCount,
                    persistentCount),
                _ => Loc.FormatApp(
                    "TemplateBlocking.CleanDescPersistentFormat",
                    persistentCount),
            };
        }
    }

    public bool ShowCloneNamePanel => IsCloneSelected;

    public bool ShowDangerAckPanel => IsCleanDangerSelected;

    public string DangerAckCheckboxLabel => Loc.FormatApp(
        "TemplateBlocking.DangerAckFormat",
        CountClearablePersistent());

    public bool ShowPrimaryDangerButton => IsCleanDangerSelected;

    public bool ShowPrimaryNormalButton => !ShowPrimaryDangerButton;

    public string PrimaryActionLabel
    {
        get
        {
            if (HasNoRemainingBlockers)
            {
                return Loc.Instance.TemplateBlockingActionContinue;
            }

            if (IsCloneSelected)
            {
                return Loc.Instance.TemplateBlockingActionCloneAndNext;
            }

            if (IsCleanDangerSelected)
            {
                return IsBusy
                    ? Loc.Instance.TemplateBlockingActionDestroying
                    : Loc.Instance.TemplateBlockingActionDestroyAndNext;
            }

            return IsBusy
                ? Loc.Instance.TemplateBlockingActionClosing
                : Loc.Instance.TemplateBlockingActionCloseAndNext;
        }
    }

    public bool CanConfirm
    {
        get
        {
            if (IsBusy)
            {
                return false;
            }

            if (HasNoRemainingBlockers)
            {
                return true;
            }

            if (IsCloneSelected)
            {
                return ResourceNameValidator.TryNormalize(CloneTemplateName, out _);
            }

            if (IsCleanDangerSelected)
            {
                return DangerAcknowledged;
            }

            return IsCleanSelected;
        }
    }

    public void Open(
        string templateId,
        string templateName,
        string defaultCloneName,
        Func<string>? actionSubjectProvider,
        IReadOnlyList<TemplateBlockingSandboxItem> blockingSandboxes,
        Func<TemplateBlockingResolution, Task> onResolvedAsync)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(templateId);
        ArgumentException.ThrowIfNullOrWhiteSpace(templateName);
        ArgumentNullException.ThrowIfNull(blockingSandboxes);
        ArgumentNullException.ThrowIfNull(onResolvedAsync);

        _templateId = templateId;
        _actionSubjectProvider = actionSubjectProvider;
        _onResolvedAsync = onResolvedAsync;
        TemplateName = templateName;
        CloneTemplateName = NormalizeDefaultCloneName(defaultCloneName, templateName);
        DangerAcknowledged = false;
        IsDetailsExpanded = false;
        IsBusy = false;
        ErrorMessage = null;

        BlockingSandboxes.Clear();
        for (int i = 0; i < blockingSandboxes.Count; i++)
        {
            BlockingSandboxes.Add(blockingSandboxes[i]);
        }

        TemplateBlockingKind kind = ClassifyKind(BlockingSandboxes);
        BlockingKind = kind;
        SelectedChoice = kind == TemplateBlockingKind.EphemeralOnly
            ? TemplateBlockingChoice.Clean
            : TemplateBlockingChoice.Clone;

        NotifyComputedCountsChanged();
        IsOpen = true;
    }

    public void Close()
    {
        IsOpen = false;
        IsBusy = false;
        ErrorMessage = null;
        DangerAcknowledged = false;
        IsDetailsExpanded = false;
        _onResolvedAsync = null;
        _templateId = string.Empty;
        _actionSubjectProvider = null;
        BlockingSandboxes.Clear();
        BlockingKind = TemplateBlockingKind.None;
    }

    public void SyncLiveState(
        SandvisorStateDocument state,
        IReadOnlyList<RunningSandboxInfo> runningSandboxes)
    {
        ArgumentNullException.ThrowIfNull(state);
        ArgumentNullException.ThrowIfNull(runningSandboxes);

        if (!IsOpen || IsBusy || string.IsNullOrWhiteSpace(_templateId))
        {
            return;
        }

        SoftwareTemplateRecord? template = FindActiveCompatibleTemplate(state, _templateId);
        if (template is null)
        {
            Close();
            return;
        }

        TemplateName = template.Name;
        ApplyLiveBlockersSnapshot(state, runningSandboxes, _templateId);
    }

    public void RefreshLocalizedText()
    {
        for (int i = 0; i < BlockingSandboxes.Count; i++)
        {
            BlockingSandboxes[i].RefreshLocalizedText();
        }

        NotifyComputedCountsChanged();
    }

    [RelayCommand]
    private void ToggleDetails()
    {
        IsDetailsExpanded = !IsDetailsExpanded;
    }

    [RelayCommand]
    private void SelectCloneChoice()
    {
        if (IsBusy || HasNoRemainingBlockers)
        {
            return;
        }

        SelectedChoice = TemplateBlockingChoice.Clone;
        DangerAcknowledged = false;
        ErrorMessage = null;
    }

    [RelayCommand]
    private void SelectCleanChoice()
    {
        if (!CanSelectClean)
        {
            return;
        }

        SelectedChoice = TemplateBlockingChoice.Clean;
        ErrorMessage = null;
    }

    [RelayCommand]
    private void Cancel()
    {
        if (IsBusy)
        {
            return;
        }

        Close();
    }

    [RelayCommand]
    private async Task ConfirmAsync()
    {
        if (!CanConfirm)
        {
            return;
        }

        Func<TemplateBlockingResolution, Task>? callback = _onResolvedAsync;
        if (callback is null)
        {
            Close();
            return;
        }

        if (HasNoRemainingBlockers)
        {
            Close();
            await callback(new TemplateBlockingResolution(CloneTemplate: false, CloneTemplateName: null));
            return;
        }

        if (IsCloneSelected)
        {
            if (!ResourceNameValidator.TryNormalize(CloneTemplateName, out string normalizedName))
            {
                return;
            }

            Close();
            await callback(new TemplateBlockingResolution(CloneTemplate: true, CloneTemplateName: normalizedName));
            return;
        }

        // Clean & install in-place: stop ephemeral sandboxes and delete persistent sandboxes sequentially.
        string targetTemplateId = _templateId;
        string targetTemplateName = TemplateName;
        List<TemplateBlockingSandboxItem> toClean = [.. BlockingSandboxes];

        IsBusy = true;
        ErrorMessage = null;
        try
        {
            for (int i = 0; i < toClean.Count; i++)
            {
                TemplateBlockingSandboxItem item = toClean[i];
                if (!item.CanClear)
                {
                    continue;
                }

                string command = item.IsPersistent ? IpcCommands.DeleteSandbox : IpcCommands.StopSandbox;
                IpcResponse response = await _backend.SendAsync(
                    new IpcRequest(Guid.NewGuid().ToString("N"), command, SandboxId: item.SandboxId));

                if (!response.Success)
                {
                    if (string.Equals(response.ErrorCode, IpcErrorCodes.NotFound, StringComparison.OrdinalIgnoreCase))
                    {
                        // Already stopped or deleted concurrently; continue clearing remaining items and verify via fresh snapshot.
                        continue;
                    }

                    if (string.Equals(response.ErrorCode, IpcErrorCodes.ElevationRequired, StringComparison.OrdinalIgnoreCase))
                    {
                        _showToast(targetTemplateName, Loc.Instance.CommonElevationCancelled, ToastSeverity.Info);
                    }
                    else
                    {
                        ErrorMessage = response.ErrorMessage ?? Loc.Instance.CommonError;
                    }

                    await _refreshStateAsync();
                    RefreshAfterCleanupAttempt(targetTemplateId);
                    return;
                }
            }

            await _refreshStateAsync();
            (SandvisorStateDocument? latestState, IReadOnlyList<RunningSandboxInfo> latestRunning) = _getCurrentSnapshot();
            if (latestState is not null)
            {
                if (FindActiveCompatibleTemplate(latestState, targetTemplateId) is null)
                {
                    Close();
                    return;
                }

                IReadOnlyList<TemplateBlockingSandboxItem> remaining = CollectBlockingSandboxes(
                    latestState,
                    latestRunning,
                    targetTemplateId,
                    _currentUserSidProvider());
                if (remaining.Count > 0)
                {
                    RefreshAfterCleanupAttempt(targetTemplateId);
                    return;
                }
            }

            Close();
            await callback(new TemplateBlockingResolution(CloneTemplate: false, CloneTemplateName: null));
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            ErrorMessage = ex.Message;
            try
            {
                await _refreshStateAsync();
            }
            catch (Exception refreshEx) when (refreshEx is not OutOfMemoryException)
            {
                _ = refreshEx;
            }

            RefreshAfterCleanupAttempt(targetTemplateId);
        }
        finally
        {
            if (IsOpen)
            {
                IsBusy = false;
            }
        }
    }

    internal static IReadOnlyList<TemplateBlockingSandboxItem> CollectBlockingSandboxes(
        SandvisorStateDocument state,
        IReadOnlyList<RunningSandboxInfo> runningSandboxes,
        string templateId,
        string? currentUserSid = null)
    {
        ArgumentNullException.ThrowIfNull(state);
        ArgumentNullException.ThrowIfNull(runningSandboxes);

        if (string.IsNullOrWhiteSpace(templateId))
        {
            return [];
        }

        string effectiveUserSid = currentUserSid ?? s_currentUserSid.Value ?? string.Empty;
        var runningById = new Dictionary<string, RunningSandboxInfo>(StringComparer.OrdinalIgnoreCase);
        for (int i = 0; i < runningSandboxes.Count; i++)
        {
            RunningSandboxInfo running = runningSandboxes[i];
            if (!running.IsTemplateMaintenance)
            {
                runningById[running.SandboxId] = running;
            }
        }

        var boundAppBySandboxId = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        if (state.Apps is { Count: > 0 } apps)
        {
            for (int i = 0; i < apps.Count; i++)
            {
                SandboxAppEntry app = apps[i];
                if (!string.IsNullOrWhiteSpace(app.BoundPersistentSandboxId)
                    && !boundAppBySandboxId.ContainsKey(app.BoundPersistentSandboxId))
                {
                    boundAppBySandboxId[app.BoundPersistentSandboxId] = app.DisplayName;
                }
            }
        }

        List<TemplateBlockingSandboxItem> items = [];
        var persistedIds = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        // 1. Running ephemeral sandboxes referencing this template (sorted first so active ephemeral work is obvious).
        for (int i = 0; i < state.Sandboxes.Count; i++)
        {
            persistedIds.Add(state.Sandboxes[i].Id);
        }

        for (int i = 0; i < runningSandboxes.Count; i++)
        {
            RunningSandboxInfo running = runningSandboxes[i];
            if (running.IsTemplateMaintenance
                || persistedIds.Contains(running.SandboxId)
                || !string.Equals(running.TemplateId, templateId, StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            TemplateBlockingSandboxStatus status = running.IsForensicHoldActive
                ? TemplateBlockingSandboxStatus.ForensicHold
                : running.State == SandboxInstanceState.Draining
                    ? TemplateBlockingSandboxStatus.Draining
                    : running.State is SandboxInstanceState.Starting or SandboxInstanceState.Restarting
                        ? TemplateBlockingSandboxStatus.Starting
                        : TemplateBlockingSandboxStatus.Running;

            bool canClear = status != TemplateBlockingSandboxStatus.ForensicHold;
            items.Add(new TemplateBlockingSandboxItem(
                sandboxId: running.SandboxId,
                name: running.Name,
                isPersistent: false,
                status: status,
                canClear: canClear));
        }

        // 2. Persistent sandboxes referencing this template (running, saved state, or stopped).
        for (int i = 0; i < state.Sandboxes.Count; i++)
        {
            SandboxProfile profile = state.Sandboxes[i];
            if (!string.Equals(profile.TemplateId, templateId, StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            bool isOtherUser = !string.IsNullOrWhiteSpace(profile.OwnerSid)
                && !string.IsNullOrWhiteSpace(effectiveUserSid)
                && !string.Equals(profile.OwnerSid, effectiveUserSid, StringComparison.OrdinalIgnoreCase);

            runningById.TryGetValue(profile.Id, out RunningSandboxInfo? liveSession);

            TemplateBlockingSandboxStatus status;
            bool canClear;
            if (isOtherUser)
            {
                status = TemplateBlockingSandboxStatus.OtherUser;
                canClear = false;
            }
            else if (liveSession?.IsForensicHoldActive == true)
            {
                status = TemplateBlockingSandboxStatus.ForensicHold;
                canClear = false;
            }
            else if (liveSession is not null)
            {
                status = TemplateBlockingSandboxStatus.Running;
                canClear = true;
            }
            else if (!string.IsNullOrWhiteSpace(profile.SavedStateFilePath))
            {
                status = TemplateBlockingSandboxStatus.SavedState;
                canClear = true;
            }
            else
            {
                status = TemplateBlockingSandboxStatus.Stopped;
                canClear = true;
            }

            long totalDiskBytes = (profile.FileSizeBytes ?? 0) + (profile.SavedStateFileSizeBytes ?? 0);
            boundAppBySandboxId.TryGetValue(profile.Id, out string? boundAppName);

            items.Add(new TemplateBlockingSandboxItem(
                sandboxId: profile.Id,
                name: profile.Name,
                isPersistent: true,
                status: status,
                canClear: canClear,
                diskSizeBytes: totalDiskBytes > 0 ? totalDiskBytes : null,
                snapshotCount: profile.Snapshots?.Count ?? 0,
                boundAppName: boundAppName));
        }

        return items;
    }

    internal static TemplateBlockingKind ClassifyKind(IReadOnlyList<TemplateBlockingSandboxItem> items)
    {
        if (items.Count == 0)
        {
            return TemplateBlockingKind.None;
        }

        bool hasEphemeral = false;
        bool hasPersistent = false;
        for (int i = 0; i < items.Count; i++)
        {
            if (!items[i].CanClear)
            {
                return TemplateBlockingKind.Protected;
            }

            if (items[i].IsPersistent)
            {
                hasPersistent = true;
            }
            else
            {
                hasEphemeral = true;
            }
        }

        return (hasEphemeral, hasPersistent) switch
        {
            (true, true) => TemplateBlockingKind.Mixed,
            (false, true) => TemplateBlockingKind.PersistentOnly,
            (true, false) => TemplateBlockingKind.EphemeralOnly,
            _ => TemplateBlockingKind.None,
        };
    }

    private void RefreshAfterCleanupAttempt(string targetTemplateId)
    {
        if (!IsOpen || !string.Equals(_templateId, targetTemplateId, StringComparison.OrdinalIgnoreCase))
        {
            return;
        }

        (SandvisorStateDocument? latestState, IReadOnlyList<RunningSandboxInfo> latestRunning) = _getCurrentSnapshot();
        if (latestState is null)
        {
            return;
        }

        SoftwareTemplateRecord? template = FindActiveCompatibleTemplate(latestState, targetTemplateId);
        if (template is null)
        {
            Close();
            return;
        }

        TemplateName = template.Name;
        ApplyLiveBlockersSnapshot(latestState, latestRunning, targetTemplateId);
    }

    private void ApplyLiveBlockersSnapshot(
        SandvisorStateDocument state,
        IReadOnlyList<RunningSandboxInfo> runningSandboxes,
        string targetTemplateId)
    {
        TemplateBlockingKind previousKind = BlockingKind;
        var previousPersistentIds = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        for (int i = 0; i < BlockingSandboxes.Count; i++)
        {
            if (BlockingSandboxes[i].IsPersistent && BlockingSandboxes[i].CanClear)
            {
                previousPersistentIds.Add(BlockingSandboxes[i].SandboxId);
            }
        }

        IReadOnlyList<TemplateBlockingSandboxItem> latest = CollectBlockingSandboxes(
            state,
            runningSandboxes,
            targetTemplateId,
            _currentUserSidProvider());
        ReconcileBlockingSandboxesInPlace(latest);

        bool introducedNewPersistent = false;
        for (int i = 0; i < BlockingSandboxes.Count; i++)
        {
            if (BlockingSandboxes[i].IsPersistent
                && BlockingSandboxes[i].CanClear
                && !previousPersistentIds.Contains(BlockingSandboxes[i].SandboxId))
            {
                introducedNewPersistent = true;
                break;
            }
        }

        TemplateBlockingKind nextKind = ClassifyKind(BlockingSandboxes);
        BlockingKind = nextKind;

        if (nextKind == TemplateBlockingKind.None)
        {
            DangerAcknowledged = false;
            ErrorMessage = null;
        }
        else if (nextKind == TemplateBlockingKind.Protected)
        {
            SelectedChoice = TemplateBlockingChoice.Clone;
            DangerAcknowledged = false;
        }
        else if (nextKind is TemplateBlockingKind.PersistentOnly or TemplateBlockingKind.Mixed)
        {
            if (previousKind is TemplateBlockingKind.None or TemplateBlockingKind.EphemeralOnly)
            {
                SelectedChoice = TemplateBlockingChoice.Clone;
                DangerAcknowledged = false;
            }
            else if (introducedNewPersistent)
            {
                // Never allow a prior acknowledgment to authorize destroying a newly discovered persistent sandbox.
                DangerAcknowledged = false;
            }
        }

        NotifyComputedCountsChanged();
    }

    internal static SoftwareTemplateRecord? FindActiveCompatibleTemplate(
        SandvisorStateDocument state,
        string templateId)
    {
        for (int i = 0; i < state.Templates.Count; i++)
        {
            SoftwareTemplateRecord candidate = state.Templates[i];
            if (string.Equals(candidate.Id, templateId, StringComparison.OrdinalIgnoreCase))
            {
                return GuestEnvironmentCompatibility.IsTemplateOutdated(state, candidate)
                    ? null
                    : candidate;
            }
        }

        return null;
    }

    private void ReconcileBlockingSandboxesInPlace(IReadOnlyList<TemplateBlockingSandboxItem> desired)
    {
        var existingById = new Dictionary<string, TemplateBlockingSandboxItem>(StringComparer.OrdinalIgnoreCase);
        for (int i = 0; i < BlockingSandboxes.Count; i++)
        {
            existingById[BlockingSandboxes[i].SandboxId] = BlockingSandboxes[i];
        }

        var desiredIds = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        for (int i = 0; i < desired.Count; i++)
        {
            desiredIds.Add(desired[i].SandboxId);
        }

        for (int i = BlockingSandboxes.Count - 1; i >= 0; i--)
        {
            if (!desiredIds.Contains(BlockingSandboxes[i].SandboxId))
            {
                BlockingSandboxes.RemoveAt(i);
            }
        }

        for (int i = 0; i < desired.Count; i++)
        {
            TemplateBlockingSandboxItem src = desired[i];
            if (existingById.TryGetValue(src.SandboxId, out TemplateBlockingSandboxItem? existing))
            {
                existing.Name = src.Name;
                existing.Status = src.Status;
                existing.CanClear = src.CanClear;
                existing.DiskSizeBytes = src.DiskSizeBytes;
                existing.SnapshotCount = src.SnapshotCount;
                existing.BoundAppName = src.BoundAppName;
                int currentIdx = BlockingSandboxes.IndexOf(existing);
                if (currentIdx >= 0 && currentIdx != i)
                {
                    BlockingSandboxes.Move(currentIdx, i);
                }
            }
            else
            {
                BlockingSandboxes.Insert(Math.Min(i, BlockingSandboxes.Count), src);
            }
        }
    }

    private void NotifyComputedCountsChanged()
    {
        OnPropertyChanged(nameof(HasRemainingBlockers));
        OnPropertyChanged(nameof(HasNoRemainingBlockers));
        OnPropertyChanged(nameof(HeaderTitle));
        OnPropertyChanged(nameof(HeaderSubtitle));
        OnPropertyChanged(nameof(ReleasedNoticeText));
        OnPropertyChanged(nameof(DetailsToggleLabel));
        OnPropertyChanged(nameof(DetailsToggleIconKind));
        OnPropertyChanged(nameof(CloneCardDescription));
        OnPropertyChanged(nameof(CleanCardTitle));
        OnPropertyChanged(nameof(CleanCardDescription));
        OnPropertyChanged(nameof(CleanDisabledTooltip));
        OnPropertyChanged(nameof(HasPersistentBlockers));
        OnPropertyChanged(nameof(IsCloneSelected));
        OnPropertyChanged(nameof(IsCleanSelected));
        OnPropertyChanged(nameof(IsCleanDangerSelected));
        OnPropertyChanged(nameof(IsCloneRecommended));
        OnPropertyChanged(nameof(IsCleanRecommended));
        OnPropertyChanged(nameof(ShowCleanIrreversibleBadge));
        OnPropertyChanged(nameof(ShowCloneNamePanel));
        OnPropertyChanged(nameof(ShowDangerAckPanel));
        OnPropertyChanged(nameof(DangerAckCheckboxLabel));
        OnPropertyChanged(nameof(ShowPrimaryNormalButton));
        OnPropertyChanged(nameof(ShowPrimaryDangerButton));
        OnPropertyChanged(nameof(PrimaryActionLabel));
        OnPropertyChanged(nameof(CanConfirm));
    }

    private int CountClearableEphemeral()
    {
        int count = 0;
        for (int i = 0; i < BlockingSandboxes.Count; i++)
        {
            if (BlockingSandboxes[i].CanClear && !BlockingSandboxes[i].IsPersistent)
            {
                count++;
            }
        }

        return count;
    }

    private int CountClearablePersistent()
    {
        int count = 0;
        for (int i = 0; i < BlockingSandboxes.Count; i++)
        {
            if (BlockingSandboxes[i].CanClear && BlockingSandboxes[i].IsPersistent)
            {
                count++;
            }
        }

        return count;
    }

    private int CountProtected()
    {
        int count = 0;
        for (int i = 0; i < BlockingSandboxes.Count; i++)
        {
            if (!BlockingSandboxes[i].CanClear)
            {
                count++;
            }
        }

        return count;
    }

    private static string NormalizeDefaultCloneName(string defaultCloneName, string fallbackTemplateName)
    {
        string candidate = string.IsNullOrWhiteSpace(defaultCloneName)
            ? fallbackTemplateName
            : defaultCloneName.Trim();
        if (candidate.Length > ResourceNameValidator.MaxLength)
        {
            candidate = candidate[..ResourceNameValidator.MaxLength].TrimEnd();
        }

        return candidate;
    }

    private static string? ResolveCurrentUserSid()
    {
        if (!OperatingSystem.IsWindows())
        {
            return null;
        }

        try
        {
            using WindowsIdentity identity = WindowsIdentity.GetCurrent();
            return identity.User?.Value;
        }
        catch (System.Security.SecurityException)
        {
            return null;
        }
        catch (UnauthorizedAccessException)
        {
            return null;
        }
    }
}
