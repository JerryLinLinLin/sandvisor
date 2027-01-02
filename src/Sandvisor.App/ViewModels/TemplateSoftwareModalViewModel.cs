using System.Collections.ObjectModel;
using System.Globalization;
using Avalonia.Media;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using Sandvisor.App.Localization;
using Sandvisor.App.Services;
using Sandvisor.Core.Localization;
using Sandvisor.Core.Models;
using Sandvisor.Core.Software;
using Sandvisor.UI.Controls;

namespace Sandvisor.App.ViewModels;

public enum TemplateSoftwareModalMode
{
    Store = 0,
    Inventory = 1,
    Queue = 2,
    Finished = 3,
}

public enum InventorySourceFilter
{
    All = 0,
    Store = 1,
    Manual = 2,
}

public sealed partial class InventoryAppItemViewModel : ObservableObject
{
    public InventoryAppItemViewModel(TemplateSoftwareEntry entry, bool isReadOnly)
    {
        Entry = entry;
        IsReadOnly = isReadOnly;
    }

    public TemplateSoftwareEntry Entry { get; }

    public string DisplayName => Entry.DisplayName;

    public string? WingetId => Entry.WingetId;

    public string VersionText => string.IsNullOrWhiteSpace(Entry.Version) ? "—" : Entry.Version;

    public string Publisher => string.IsNullOrWhiteSpace(Entry.Publisher)
        ? Loc.Instance.SoftwareStoreUnknownPublisher
        : Entry.Publisher;

    public TemplateSoftwareSource Source => Entry.Source;

    public bool IsStoreManaged => !string.IsNullOrWhiteSpace(Entry.WingetId);

    public bool IsManual => !IsStoreManaged;

    public bool IsSystemBuiltIn => string.Equals(Entry.Category, "builtin", StringComparison.OrdinalIgnoreCase);

    public string FallbackGlyph => DisplayName.Length > 0 ? DisplayName[..1] : "A";

    [ObservableProperty]
    public partial IImage? IconBitmap { get; set; }

    [ObservableProperty]
    public partial bool NeedsLightBackdrop { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(CanUpdate))]
    [NotifyPropertyChangedFor(nameof(CanUninstall))]
    public partial bool IsReadOnly { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasUpdate))]
    [NotifyPropertyChangedFor(nameof(CanUpdate))]
    [NotifyPropertyChangedFor(nameof(UpdateVersionText))]
    public partial string? AvailableUpdateVersion { get; set; }

    public bool HasUpdate => !string.IsNullOrWhiteSpace(AvailableUpdateVersion);

    public string UpdateVersionText => HasUpdate ? $"→ {AvailableUpdateVersion}" : string.Empty;

    public bool CanUpdate => HasUpdate && IsStoreManaged && !IsReadOnly;

    public bool CanUninstall => !IsReadOnly && !IsSystemBuiltIn;

    public void RefreshLocalizedText()
    {
        OnPropertyChanged(nameof(Publisher));
    }
}

public sealed partial class SoftwareQueueItemViewModel : ObservableObject
{
    public SoftwareQueueItemViewModel(TemplateSoftwareJobItemState state)
    {
        WingetId = state.WingetId;
        DisplayName = state.DisplayName;
        Kind = state.Kind;
        IconKey = state.IconKey;
        Update(state);
    }

    public string WingetId { get; }

    public string DisplayName { get; }

    public TemplateSoftwareOperationKind Kind { get; }

    public string? IconKey { get; }

    public string FallbackGlyph => DisplayName.Length > 0 ? DisplayName[..1] : "P";

    public bool ShowKindLabel => Kind != TemplateSoftwareOperationKind.Install;

    public string KindLabel => Kind == TemplateSoftwareOperationKind.Upgrade
        ? Loc.Instance.SoftwareStoreOpUpgrade
        : Loc.Instance.SoftwareStoreOpInstall;

    [ObservableProperty]
    public partial IImage? IconBitmap { get; set; }

    [ObservableProperty]
    public partial bool NeedsLightBackdrop { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsQueued))]
    [NotifyPropertyChangedFor(nameof(IsActive))]
    [NotifyPropertyChangedFor(nameof(IsSucceeded))]
    [NotifyPropertyChangedFor(nameof(IsFailed))]
    [NotifyPropertyChangedFor(nameof(IsCanceled))]
    [NotifyPropertyChangedFor(nameof(CanRemove))]
    [NotifyPropertyChangedFor(nameof(ShowDetailText))]
    [NotifyPropertyChangedFor(nameof(DisplayDetailText))]
    [NotifyPropertyChangedFor(nameof(IsDetailMono))]
    [NotifyPropertyChangedFor(nameof(IsDetailAccent))]
    [NotifyPropertyChangedFor(nameof(IsDetailDanger))]
    public partial TemplateSoftwareJobItemStatus Status { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(ShowDetailText))]
    [NotifyPropertyChangedFor(nameof(DisplayDetailText))]
    public partial string DetailText { get; set; } = string.Empty;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(ShowDetailText))]
    [NotifyPropertyChangedFor(nameof(DisplayDetailText))]
    public partial string? InstalledVersion { get; set; }

    public bool IsQueued => Status == TemplateSoftwareJobItemStatus.Queued;

    public bool IsActive => Status == TemplateSoftwareJobItemStatus.Installing;

    public bool IsSucceeded => Status is TemplateSoftwareJobItemStatus.Succeeded or TemplateSoftwareJobItemStatus.AlreadyUpToDate;

    public bool IsFailed => Status == TemplateSoftwareJobItemStatus.Failed;

    public bool IsCanceled => Status == TemplateSoftwareJobItemStatus.Canceled;

    public bool CanRemove => IsQueued;

    public string DisplayDetailText => IsSucceeded
        ? (InstalledVersion ?? string.Empty)
        : (IsQueued ? string.Empty : DetailText);

    public bool ShowDetailText => !string.IsNullOrWhiteSpace(DisplayDetailText);

    public bool IsDetailMono => IsSucceeded;

    public bool IsDetailAccent => IsActive;

    public bool IsDetailDanger => IsFailed;

    public void Update(TemplateSoftwareJobItemState state)
    {
        Status = state.Status;
        InstalledVersion = state.InstalledVersion;
        DetailText = !string.IsNullOrWhiteSpace(state.DetailKey)
            ? SandvisorLocalizer.FormatOrFallback(state.DetailKey, state.DetailArgs, state.Detail ?? string.Empty)
            : (state.Detail ?? string.Empty);
    }

    public TemplateSoftwareOperationRequest ToOperation() => new(WingetId, DisplayName, Kind, IconKey);

    public void BindIcon(SoftwareCatalogService catalog, SoftwareTemplateRecord? template)
    {
        // Strict Tier 3 (SHA-256 verified store icon) > Tier 1 (current template) > Tier 2 (learned community).
        SoftwareCatalogEntry? catalogEntry = catalog.FindCatalogEntry(WingetId);
        if (catalogEntry is not null && catalog.TryGetStoreIcon(catalogEntry.IconKey) is { } storeIcon)
        {
            IconBitmap = storeIcon;
            NeedsLightBackdrop = catalogEntry.NeedsLightBackdrop;
            return;
        }

        TemplateSoftwareEntry? installed = template?.SoftwareInventory?.FirstOrDefault(
            entry => string.Equals(entry.WingetId, WingetId, StringComparison.OrdinalIgnoreCase));
        if (installed is not null
            && catalog.TryGetTemplateEntryIcon(template!.Id, installed, out bool templateLight) is { } templateIcon)
        {
            IconBitmap = templateIcon;
            NeedsLightBackdrop = templateLight;
            return;
        }

        if (catalogEntry is null && catalog.TryGetLearnedCommunityIcon(WingetId, out bool learnedLight) is { } learnedIcon)
        {
            IconBitmap = learnedIcon;
            NeedsLightBackdrop = learnedLight;
            return;
        }

        if (!string.IsNullOrWhiteSpace(IconKey))
        {
            IconBitmap = catalog.TryGetStoreIcon(IconKey);
        }
    }

    public void RefreshLocalizedText()
    {
        OnPropertyChanged(nameof(KindLabel));
    }
}

public sealed partial class TemplateSoftwareModalViewModel : ObservableObject, IDisposable
{
    private readonly ISandvisorBackendClient _backend;
    private readonly SoftwareCatalogService _catalog;
    private readonly Func<Task> _refreshStateAsync;
    private readonly Func<string, Task> _openEditorDesktopAsync;
    private readonly Func<string, Task<SoftwareTemplateRecord?>> _cloneTemplateForEditAsync;
    private readonly Func<string, string, Task> _sealTemplateAsync;
    private readonly Action<TemplateSoftwareJobState> _publishJob;
    private readonly Action<string, string, ToastSeverity> _showToast;
    private readonly Action<string> _showErrorDialog;
    private readonly Action<ModalDialogViewModel> _showDialog;
    private readonly Action _closeDialog;
    private readonly Action _closeModal;

    private readonly Dictionary<string, string> _availableUpdatesByWingetId = new(StringComparer.OrdinalIgnoreCase);
    private readonly DelayedSkeletonGate _inventorySkeletonGate;

    private CancellationTokenSource? _updateCheckCts;
    private CancellationTokenSource? _jobPollCts;
    private SoftwareTemplateRecord? _template;
    private SandvisorGlobalSettings? _globalSettings;
    private int _dependentSandboxCount;
    private int _openGeneration;
    private List<TemplateSoftwareOperationRequest>? _pendingRestartOps;
    private bool _pendingRestartAutoSeal;

    // Stays set while the user confirms a restart of the template, which sends the same apps again.
    private bool _isRetrySubmission;
    private TemplateSoftwareJobState? _job;
    private bool _isApplyingJobState;
    private int _pendingAutoSealChanges;
    private bool _disposed;

    public TemplateSoftwareModalViewModel(
        ISandvisorBackendClient backend,
        SoftwareCatalogService catalog,
        Func<Task> refreshStateAsync,
        Func<string, Task> openEditorDesktopAsync,
        Func<string, Task<SoftwareTemplateRecord?>> cloneTemplateForEditAsync,
        Func<string, string, Task> sealTemplateAsync,
        Action<TemplateSoftwareJobState> publishJob,
        ShellUiCallbacks ui,
        Action closeModal)
    {
        ArgumentNullException.ThrowIfNull(publishJob);
        ArgumentNullException.ThrowIfNull(ui);

        _backend = backend;
        _catalog = catalog;
        _refreshStateAsync = refreshStateAsync;
        _openEditorDesktopAsync = openEditorDesktopAsync;
        _cloneTemplateForEditAsync = cloneTemplateForEditAsync;
        _sealTemplateAsync = sealTemplateAsync;
        _publishJob = publishJob;
        _showToast = ui.ShowToast;
        _showErrorDialog = ui.ShowErrorDialog;
        _showDialog = ui.ShowDialog;
        _closeDialog = ui.CloseDialog;
        _closeModal = closeModal;
        _inventorySkeletonGate = new DelayedSkeletonGate(NotifyInventorySkeletonChanged);
        Result = new SoftwareJobResultViewModel(
            operations => SubmitOrAppendOperationsAsync([.. operations], isRetry: true),
            item => item.BindIcon(_catalog, _template));
        Store = new SoftwareStoreViewModel(
            catalog,
            SoftwareStoreUsage.EditTemplate,
            new SoftwareStoreActions(
                OpenEditorDesktopAsync,
                operation => SubmitOrAppendOperationsAsync([operation]),
                ShowUninstallDialog));
        Store.SelectionChanged += OnStoreSelectionChanged;
        _catalog.IconsUpdated += OnIconsUpdated;
    }

    public SoftwareStoreViewModel Store { get; }

    internal void SetSkeletonTimingsForTesting(TimeSpan showDelay, TimeSpan minHoldDuration)
    {
        _inventorySkeletonGate.ShowDelay = showDelay;
        _inventorySkeletonGate.MinHoldDuration = minHoldDuration;
        Store.SetSkeletonTimingsForTesting(showDelay, minHoldDuration);
    }

    partial void OnModeChanged(TemplateSoftwareModalMode value)
    {
        Store.CloseDetail();
    }

    public ObservableCollection<InventoryAppItemViewModel> FilteredInventoryApps { get; } = [];

    public ObservableCollection<InventoryAppItemViewModel> BuiltInInventoryApps { get; } = [];

    public ObservableCollection<SoftwareQueueItemViewModel> QueueItems { get; } = [];

    public ObservableCollection<InstallStepItem> QueueSteps { get; } =
    [
        new("Apps.WizardProgressStepTemplate"),
        new("Apps.WizardProgressStepInstall"),
        new("Apps.WizardProgressStepFinalize"),
    ];

    public SoftwareJobResultViewModel Result { get; }

    public string TemplateId => _template?.Id ?? string.Empty;

    [ObservableProperty]
    public partial string TemplateName { get; set; } = string.Empty;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsStoreMode))]
    [NotifyPropertyChangedFor(nameof(IsInventoryMode))]
    [NotifyPropertyChangedFor(nameof(IsQueueMode))]
    [NotifyPropertyChangedFor(nameof(IsFinishedMode))]
    [NotifyPropertyChangedFor(nameof(IsBrowsingMode))]
    [NotifyPropertyChangedFor(nameof(ShowHeaderSegTrack))]
    [NotifyPropertyChangedFor(nameof(ShowHeaderStatusText))]
    [NotifyPropertyChangedFor(nameof(HeaderStatusText))]
    [NotifyPropertyChangedFor(nameof(CanOpenEditorDesktop))]
    [NotifyPropertyChangedFor(nameof(ShowReturnToQueueButton))]
    [NotifyPropertyChangedFor(nameof(ShowAirGappedTempInternetIndicator))]
    [NotifyPropertyChangedFor(nameof(ShowRdpActiveBanner))]
    [NotifyPropertyChangedFor(nameof(ShowToolbarRefreshInventoryButton))]
    [NotifyPropertyChangedFor(nameof(ShowFinalizeButtonInInventory))]
    [NotifyPropertyChangedFor(nameof(CanRefreshInventoryFromVm))]
    [NotifyPropertyChangedFor(nameof(ShowToolbarRefreshInventoryButton))]
    [NotifyPropertyChangedFor(nameof(ShowModalFooter))]
    [NotifyPropertyChangedFor(nameof(ShowReadOnlyFooter))]
    [NotifyPropertyChangedFor(nameof(ShowStoreFooter))]
    public partial TemplateSoftwareModalMode Mode { get; set; } = TemplateSoftwareModalMode.Store;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsEditable))]
    [NotifyPropertyChangedFor(nameof(CanOpenEditorDesktop))]
    [NotifyPropertyChangedFor(nameof(ShowReadOnlyIndicator))]
    [NotifyPropertyChangedFor(nameof(ShowAirGappedTempInternetIndicator))]
    [NotifyPropertyChangedFor(nameof(ShowAutoSealOption))]
    [NotifyPropertyChangedFor(nameof(ShowFinalizeButtonInInventory))]
    [NotifyPropertyChangedFor(nameof(CanRefreshInventoryFromVm))]
    [NotifyPropertyChangedFor(nameof(ShowToolbarRefreshInventoryButton))]
    [NotifyPropertyChangedFor(nameof(ShowModalFooter))]
    [NotifyPropertyChangedFor(nameof(ShowReadOnlyFooter))]
    [NotifyPropertyChangedFor(nameof(ShowStoreFooter))]
    public partial bool IsReadOnlyTemplate { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(ShowRdpActiveBanner))]
    [NotifyPropertyChangedFor(nameof(ShowToolbarRefreshInventoryButton))]
    [NotifyPropertyChangedFor(nameof(ShowFinalizeButtonInInventory))]
    [NotifyPropertyChangedFor(nameof(ShowModalFooter))]
    [NotifyPropertyChangedFor(nameof(CanRefreshInventoryFromVm))]
    [NotifyPropertyChangedFor(nameof(IsDotBlue))]
    [NotifyPropertyChangedFor(nameof(IsDotWarn))]
    [NotifyPropertyChangedFor(nameof(IsDotOn))]
    public partial bool IsMaintenanceOpen { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(ShowRdpActiveBanner))]
    [NotifyPropertyChangedFor(nameof(ShowToolbarRefreshInventoryButton))]
    public partial bool IsEditorDesktopOpen { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsDotBlue))]
    [NotifyPropertyChangedFor(nameof(IsDotWarn))]
    [NotifyPropertyChangedFor(nameof(IsDotOn))]
    [NotifyPropertyChangedFor(nameof(ShowFinalizeButtonInInventory))]
    [NotifyPropertyChangedFor(nameof(ShowModalFooter))]
    public partial bool IsDraftTemplate { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsDotBlue))]
    [NotifyPropertyChangedFor(nameof(IsDotWarn))]
    [NotifyPropertyChangedFor(nameof(IsDotOn))]
    [NotifyPropertyChangedFor(nameof(StorePrimaryActionText))]
    [NotifyPropertyChangedFor(nameof(ShowAutoSealOption))]
    [NotifyPropertyChangedFor(nameof(ShowReturnToQueueButton))]
    [NotifyPropertyChangedFor(nameof(CanOpenEditorDesktop))]
    [NotifyPropertyChangedFor(nameof(ShowAirGappedTempInternetIndicator))]
    [NotifyPropertyChangedFor(nameof(CanRefreshInventoryFromVm))]
    [NotifyPropertyChangedFor(nameof(ShowToolbarRefreshInventoryButton))]
    [NotifyPropertyChangedFor(nameof(ShowFinalizeButtonInInventory))]
    [NotifyPropertyChangedFor(nameof(ShowModalFooter))]
    public partial bool IsJobActiveForCurrentTemplate { get; set; }

    [ObservableProperty]
    public partial bool IsCloningForEdit { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(CanOpenEditorDesktop))]
    public partial bool IsOpeningDesktop { get; set; }

    [ObservableProperty]
    public partial bool IsSubmittingJob { get; set; }

    [ObservableProperty]
    public partial bool AutoSealAfterInstall { get; set; } = true;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsInventoryFilterAll))]
    [NotifyPropertyChangedFor(nameof(IsInventoryFilterStore))]
    [NotifyPropertyChangedFor(nameof(IsInventoryFilterManual))]
    public partial InventorySourceFilter InventoryFilter { get; set; } = InventorySourceFilter.All;

    [ObservableProperty]
    public partial bool IsCheckingUpdates { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(CanRefreshInventoryFromVm))]
    [NotifyPropertyChangedFor(nameof(ShowToolbarRefreshInventoryButton))]
    public partial bool IsRefreshingInventory { get; set; }

    [ObservableProperty]
    public partial bool IsBuiltInSectionExpanded { get; set; }

    [ObservableProperty]
    public partial bool IsQueueLogExpanded { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(ShowAirGappedRestartBanner))]
    [NotifyPropertyChangedFor(nameof(ShowRdpActiveBanner))]
    [NotifyPropertyChangedFor(nameof(ShowToolbarRefreshInventoryButton))]
    [NotifyPropertyChangedFor(nameof(ShowAirGappedTempInternetIndicator))]
    public partial bool ShowAirGappedRestartConfirm { get; set; }

    [ObservableProperty]
    public partial string QueueLogText { get; set; } = string.Empty;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(CanOpenEditorDesktop))]
    [NotifyPropertyChangedFor(nameof(ShowFinalizeButtonInInventory))]
    [NotifyPropertyChangedFor(nameof(ShowModalFooter))]
    public partial bool IsFinishedAutoSealed { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(ShowAllUpToDateNotice))]
    public partial bool HasCheckedAllUpToDate { get; set; }

    public bool IsStoreMode => Mode == TemplateSoftwareModalMode.Store;

    public bool IsInventoryMode => Mode == TemplateSoftwareModalMode.Inventory;

    public bool IsQueueMode => Mode == TemplateSoftwareModalMode.Queue;

    public bool IsFinishedMode => Mode == TemplateSoftwareModalMode.Finished;

    public bool IsBrowsingMode => IsStoreMode || IsInventoryMode;

    public bool ShowHeaderSegTrack => IsBrowsingMode;

    public bool ShowHeaderStatusText => IsQueueMode;

    public string HeaderStatusText => IsQueueMode && _job is { IsRunning: true } job
        ? SoftwareJobText.GetStage(job)
        : string.Empty;

    /// <summary>
    /// Gets whether the running job still takes more software.
    /// </summary>
    public bool CanAppendToQueue => _job is { CanAppend: true };

    /// <summary>
    /// Gets whether there is still something to stop. After that the template only gets ready again.
    /// </summary>
    public bool CanStopQueue => _job is { CanCancel: true };

    public bool ShowQueueAutoSealOption => _job is { CanCancel: true, CanChangeAutoSeal: true };

    public string StopQueueText => _job is { IsUpdateOnly: true }
        ? Loc.Instance.SoftwareStoreStopUpdateAction
        : Loc.Instance.SoftwareStoreStopInstallAction;

    public bool CanSubmitSelection => Store.HasSelection && (!IsJobActiveForCurrentTemplate || CanAppendToQueue);

    /// <summary>
    /// Returns whether the window shows the progress or the result of the job in the given template.
    /// </summary>
    public bool IsShowingJobOf(string templateId) =>
        (IsQueueMode || IsFinishedMode)
        && string.Equals(_template?.Id, templateId, StringComparison.OrdinalIgnoreCase);

    public bool IsEditable => !IsReadOnlyTemplate;

    public bool CanOpenEditorDesktop =>
        !IsReadOnlyTemplate
        && !IsOpeningDesktop
        && !ShowReturnToQueueButton
        && _job is not { IsRunning: true, Phase: TemplateSoftwareJobPhase.FinalizingTemplate }
        && !(IsFinishedMode && IsFinishedAutoSealed);

    public bool ShowReadOnlyIndicator => IsReadOnlyTemplate;

    public string ReadOnlyCompactLabel => Loc.FormatApp("SoftwareStore.ReadOnlyCompactFormat", _dependentSandboxCount);

    public string ReadOnlyBannerText => Loc.FormatApp("SoftwareStore.ReadOnlyBannerFormat", _dependentSandboxCount);

    public bool ShowAirGappedRestartBanner => ShowAirGappedRestartConfirm && !IsReadOnlyTemplate;

    public bool ShowAirGappedTempInternetIndicator =>
        !IsReadOnlyTemplate
        && !ShowAirGappedRestartConfirm
        && IsBrowsingMode
        && !IsJobActiveForCurrentTemplate
        && _globalSettings?.TemplateNetworkMode == NetworkIsolationMode.AirGapped;

    public string? CurrentTemplateId => _template?.Id;

    public bool ShowRdpActiveBanner => IsEditorDesktopOpen && IsMaintenanceOpen && !IsReadOnlyTemplate && !ShowAirGappedRestartConfirm && IsBrowsingMode;

    public bool IsDotBlue => IsJobActiveForCurrentTemplate || IsMaintenanceOpen;

    public bool IsDotWarn => !IsDotBlue && IsDraftTemplate;

    public bool IsDotOn => !IsDotBlue && !IsDotWarn;

    public string StorePrimaryActionText => IsJobActiveForCurrentTemplate
        ? Loc.FormatApp("SoftwareStore.AddToQueueFormat", Store.SelectedCount)
        : Loc.FormatApp("SoftwareStore.InstallSelectedFormat", Store.SelectedCount);

    public bool ShowStoreFooter => IsStoreMode && IsEditable;

    public bool ShowAutoSealOption => IsEditable && !IsJobActiveForCurrentTemplate;

    public bool ShowReturnToQueueButton => IsJobActiveForCurrentTemplate && IsBrowsingMode;

    public int InstalledUserAppCount => CountUserInstalledApps();

    public bool HasInstalledUserApps => InstalledUserAppCount > 0;

    public string InstalledUserAppCountText => InstalledUserAppCount.ToString(CultureInfo.InvariantCulture);

    public bool IsInventoryFilterAll => InventoryFilter == InventorySourceFilter.All;

    public bool IsInventoryFilterStore => InventoryFilter == InventorySourceFilter.Store;

    public bool IsInventoryFilterManual => InventoryFilter == InventorySourceFilter.Manual;

    public bool HasFilteredInventoryApps => FilteredInventoryApps.Count > 0;

    public bool IsInventoryRefreshPending => _inventorySkeletonGate.IsPending;

    public bool ShowInventorySkeleton => _inventorySkeletonGate.IsSkeletonVisible && FilteredInventoryApps.Count == 0;

    public bool ShowInventoryAppsList => HasFilteredInventoryApps && !ShowInventorySkeleton;

    public bool ShowInventoryEmptyState => FilteredInventoryApps.Count == 0 && !IsInventoryRefreshPending;

    public bool HasBuiltInApps => BuiltInInventoryApps.Count > 0;

    public string BuiltInDisclosureLabel => Loc.FormatApp("SoftwareStore.BuiltInAppsFormat", BuiltInInventoryApps.Count);

    public int UpdatableAppCount => CountUpdatableApps();

    public bool HasUpdatableApps => UpdatableAppCount > 0 && IsEditable;

    public bool ShowAllUpToDateNotice => HasCheckedAllUpToDate && !HasUpdatableApps && !IsCheckingUpdates;

    public string UpdateAllButtonText => Loc.FormatApp("SoftwareStore.UpdateAllFormat", UpdatableAppCount);

    /// <summary>
    /// Gets whether the list can be read again: from the running desktop, or from the disk of a locked template whose
    /// last check failed.
    /// </summary>
    public bool CanRefreshInventoryFromVm => !IsJobActiveForCurrentTemplate
        && !IsRefreshingInventory
        && (IsMaintenanceOpen
            ? !IsReadOnlyTemplate
            : _template is { IsSealedReadOnly: true, NeedsSoftwareCheck: true });

    public bool ShowToolbarRefreshInventoryButton => CanRefreshInventoryFromVm && !ShowRdpActiveBanner;

    public bool ShowFinalizeButtonInInventory =>
        IsEditable
        && (IsDraftTemplate || IsMaintenanceOpen)
        && !IsJobActiveForCurrentTemplate
        && !(IsFinishedMode && IsFinishedAutoSealed);

    public bool ShowReadOnlyFooter => IsBrowsingMode && IsReadOnlyTemplate;

    public bool ShowModalFooter =>
        IsQueueMode
        || IsFinishedMode
        || ShowReadOnlyFooter
        || ShowStoreFooter
        || (IsInventoryMode && ShowFinalizeButtonInInventory);

    public bool HasQueueLog => !string.IsNullOrWhiteSpace(QueueLogText);

    public void OpenForTemplate(
        SoftwareTemplateRecord template,
        SandvisorGlobalSettings? settings,
        int dependentSandboxCount,
        bool isMaintenanceOpen,
        TemplateSoftwareJobState? activeOrLatestJob,
        bool preferInventoryTab = false,
        bool showCompletedJobSummary = false,
        bool isEditorDesktopOpen = false)
    {
        ArgumentNullException.ThrowIfNull(template);

        _openGeneration++;
        StopJobPolling();
        CancelUpdateCheck();
        Store.CloseDetail();
        _inventorySkeletonGate.Reset();

        _template = template;
        _globalSettings = settings;
        _dependentSandboxCount = dependentSandboxCount;
        _pendingRestartOps = null;
        _availableUpdatesByWingetId.Clear();
        QueueItems.Clear();
        Result.Clear();
        Result.IsRetryAllowed = dependentSandboxCount == 0;
        _job = null;
        IsJobActiveForCurrentTemplate = false;
        QueueLogText = string.Empty;
        IsCheckingUpdates = false;
        IsRefreshingInventory = false;

        TemplateName = template.Name;
        IsReadOnlyTemplate = dependentSandboxCount > 0;
        IsMaintenanceOpen = isMaintenanceOpen;
        IsEditorDesktopOpen = isMaintenanceOpen && isEditorDesktopOpen;
        IsDraftTemplate = !template.IsSealedReadOnly;
        ShowAirGappedRestartConfirm = false;

        // Apps only start from a locked template. A user who is editing it by hand decides when that is done.
        AutoSealAfterInstall = !isMaintenanceOpen;
        IsQueueLogExpanded = false;
        IsBuiltInSectionExpanded = false;
        HasCheckedAllUpToDate = false;
        IsFinishedAutoSealed = false;

        _catalog.EnsureTemplateIconsLoaded(template);
        Store.Open(template, IsReadOnlyTemplate);

        bool matchesThisTemplate = activeOrLatestJob is not null
            && string.Equals(activeOrLatestJob.TemplateId, template.Id, StringComparison.OrdinalIgnoreCase);
        bool hasRunningJobForThis = matchesThisTemplate && activeOrLatestJob!.IsRunning;
        bool hasCompletedJobToShow = showCompletedJobSummary && matchesThisTemplate && activeOrLatestJob!.IsCompleted;
        IsJobActiveForCurrentTemplate = hasRunningJobForThis;

        RebuildInventoryLists();

        if (hasRunningJobForThis && activeOrLatestJob is not null)
        {
            ApplyJobState(activeOrLatestJob, switchToQueueIfRunning: true);
            StartJobPolling();
        }
        else if (hasCompletedJobToShow && activeOrLatestJob is not null)
        {
            ApplyJobState(activeOrLatestJob, switchToQueueIfRunning: true);
        }
        else if (IsReadOnlyTemplate || preferInventoryTab)
        {
            Mode = TemplateSoftwareModalMode.Inventory;
        }
        else
        {
            Mode = TemplateSoftwareModalMode.Store;
        }

        NotifyAllComputedProperties();
    }

    public void SyncFromState(
        SandvisorStateDocument state,
        IReadOnlyList<RunningSandboxInfo> runningSandboxes,
        IReadOnlyList<string> editingTemplateIds,
        TemplateSoftwareJobState? latestJob,
        bool? isEditorDesktopOpen = null)
    {
        _globalSettings = state.Settings;
        if (_template is null)
        {
            return;
        }

        SoftwareTemplateRecord? updated = null;
        for (int i = 0; i < state.Templates.Count; i++)
        {
            if (string.Equals(state.Templates[i].Id, _template.Id, StringComparison.OrdinalIgnoreCase))
            {
                updated = state.Templates[i];
                break;
            }
        }

        if (updated is null)
        {
            return;
        }

        (int depCount, bool maintOpen) = ResolveTemplateRuntimeUsage(
            state,
            runningSandboxes,
            editingTemplateIds,
            updated.Id);

        bool inventoryChanged = updated.SoftwareInventoryScannedAtUtc != _template.SoftwareInventoryScannedAtUtc
            || (updated.SoftwareInventory?.Count ?? 0) != (_template.SoftwareInventory?.Count ?? 0);

        bool nextReadOnly = depCount > 0;
        bool readOnlyChanged = IsReadOnlyTemplate != nextReadOnly;
        _template = updated;
        _dependentSandboxCount = depCount;
        TemplateName = updated.Name;
        IsReadOnlyTemplate = nextReadOnly;
        Result.IsRetryAllowed = !nextReadOnly;
        IsMaintenanceOpen = maintOpen;
        IsEditorDesktopOpen = maintOpen && (isEditorDesktopOpen ?? IsEditorDesktopOpen);
        IsDraftTemplate = !updated.IsSealedReadOnly;

        if (readOnlyChanged)
        {
            for (int i = 0; i < FilteredInventoryApps.Count; i++)
            {
                FilteredInventoryApps[i].IsReadOnly = nextReadOnly;
            }
        }

        if (inventoryChanged)
        {
            _catalog.EnsureTemplateIconsLoaded(updated);
            RebuildInventoryLists();
            Store.SetAvailableUpdates(_availableUpdatesByWingetId);
            if (HasCheckedAllUpToDate)
            {
                HasCheckedAllUpToDate = _availableUpdatesByWingetId.Count == 0;
            }
        }

        if (readOnlyChanged || inventoryChanged)
        {
            Store.SetTarget(updated, nextReadOnly);
        }

        if (latestJob is not null
            && string.Equals(latestJob.TemplateId, updated.Id, StringComparison.OrdinalIgnoreCase))
        {
            ApplyJobState(latestJob, switchToQueueIfRunning: false);
        }
        else if (IsJobActiveForCurrentTemplate)
        {
            _job = null;
            IsJobActiveForCurrentTemplate = false;
            StopJobPolling();
            Store.SetQueuedPackages(new HashSet<string>());
        }

        NotifyAllComputedProperties();
    }

    public void UpdateEditorDesktopOpen(string templateId, bool isEditorDesktopOpen)
    {
        if (_template is null
            || !string.Equals(_template.Id, templateId, StringComparison.OrdinalIgnoreCase))
        {
            return;
        }

        if (isEditorDesktopOpen && !IsMaintenanceOpen)
        {
            IsMaintenanceOpen = true;
        }

        IsEditorDesktopOpen = isEditorDesktopOpen;
        OnPropertyChanged(nameof(ShowRdpActiveBanner));
        OnPropertyChanged(nameof(ShowToolbarRefreshInventoryButton));
    }

    public void RefreshLocalizedText()
    {
        Store.RefreshLocalizedText();
        for (int i = 0; i < FilteredInventoryApps.Count; i++)
        {
            FilteredInventoryApps[i].RefreshLocalizedText();
        }

        for (int i = 0; i < BuiltInInventoryApps.Count; i++)
        {
            BuiltInInventoryApps[i].RefreshLocalizedText();
        }

        for (int i = 0; i < QueueItems.Count; i++)
        {
            QueueItems[i].RefreshLocalizedText();
        }

        for (int i = 0; i < QueueSteps.Count; i++)
        {
            QueueSteps[i].RefreshLocalizedText();
        }

        Result.RefreshLocalizedText();
        NotifyAllComputedProperties();
    }

    public void OnModalClosed()
    {
        _openGeneration++;
        StopJobPolling();
        CancelUpdateCheck();
        Store.Close();
        _inventorySkeletonGate.Reset();
    }

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;
        _openGeneration++;
        _catalog.IconsUpdated -= OnIconsUpdated;
        Store.SelectionChanged -= OnStoreSelectionChanged;
        StopJobPolling();
        CancelUpdateCheck();
        _inventorySkeletonGate.Dispose();
        Store.Dispose();
    }

    [RelayCommand]
    private void SelectStoreTab()
    {
        Mode = TemplateSoftwareModalMode.Store;
        NotifyAllComputedProperties();
    }

    [RelayCommand]
    private void SelectInventoryTab()
    {
        Mode = TemplateSoftwareModalMode.Inventory;
        NotifyAllComputedProperties();
    }

    [RelayCommand]
    private void ReturnToQueueView()
    {
        if (IsJobActiveForCurrentTemplate)
        {
            Mode = TemplateSoftwareModalMode.Queue;
            NotifyAllComputedProperties();
        }
    }

    [RelayCommand]
    private void OpenInventoryItemDetail(InventoryAppItemViewModel? item)
    {
        if (item is not null)
        {
            Store.OpenInstalledAppDetail(item);
        }
    }

    [RelayCommand]
    private async Task InstallSelectedAsync()
    {
        if (!CanSubmitSelection || IsReadOnlyTemplate || IsSubmittingJob)
        {
            return;
        }

        await SubmitOrAppendOperationsAsync(
            [.. Store.SelectedPackages.Select(static package => package.ToOperation(TemplateSoftwareOperationKind.Install))]);
    }

    [RelayCommand]
    private async Task ConfirmAirGappedRestartAndInstallAsync()
    {
        if (_pendingRestartOps is null || _pendingRestartOps.Count == 0)
        {
            ShowAirGappedRestartConfirm = false;
            return;
        }

        List<TemplateSoftwareOperationRequest> ops = _pendingRestartOps;
        bool autoSeal = _pendingRestartAutoSeal;
        _pendingRestartOps = null;
        ShowAirGappedRestartConfirm = false;
        await StartNewJobAsync(ops, autoSeal, restartMaintenanceForNetwork: true);
    }

    [RelayCommand]
    private void DismissAirGappedRestartBanner()
    {
        _pendingRestartOps = null;
        ShowAirGappedRestartConfirm = false;
    }

    [RelayCommand]
    private void SetInventoryFilterAll()
    {
        InventoryFilter = InventorySourceFilter.All;
        RebuildInventoryLists();
    }

    [RelayCommand]
    private void SetInventoryFilterStore()
    {
        InventoryFilter = InventorySourceFilter.Store;
        RebuildInventoryLists();
    }

    [RelayCommand]
    private void SetInventoryFilterManual()
    {
        InventoryFilter = InventorySourceFilter.Manual;
        RebuildInventoryLists();
    }

    [RelayCommand]
    private void ToggleBuiltInSection()
    {
        IsBuiltInSectionExpanded = !IsBuiltInSectionExpanded;
    }

    [RelayCommand]
    private void ToggleQueueLog()
    {
        IsQueueLogExpanded = !IsQueueLogExpanded;
    }

    [RelayCommand]
    private async Task CheckForUpdatesAsync()
    {
        if (IsCheckingUpdates || _template?.SoftwareInventory is not { Count: > 0 } inventory)
        {
            return;
        }

        string targetTemplateId = _template.Id;
        int generation = _openGeneration;

        var wingetIds = new List<string>();
        for (int i = 0; i < inventory.Count; i++)
        {
            if (!string.Equals(inventory[i].Category, "builtin", StringComparison.OrdinalIgnoreCase)
                && !string.IsNullOrWhiteSpace(inventory[i].WingetId))
            {
                wingetIds.Add(inventory[i].WingetId!);
            }
        }

        if (wingetIds.Count == 0)
        {
            HasCheckedAllUpToDate = true;
            NotifyInventoryProperties();
            return;
        }

        CancelUpdateCheck();
        var cts = new CancellationTokenSource();
        _updateCheckCts = cts;
        IsCheckingUpdates = true;
        OnPropertyChanged(nameof(ShowAllUpToDateNotice));
        try
        {
            IReadOnlyDictionary<string, string> latestVersions = await _catalog
                .CheckLatestVersionsAsync(wingetIds, cts.Token)
                .ConfigureAwait(true);

            if (_disposed
                || cts.Token.IsCancellationRequested
                || generation != _openGeneration
                || !string.Equals(_template?.Id, targetTemplateId, StringComparison.OrdinalIgnoreCase))
            {
                return;
            }

            _availableUpdatesByWingetId.Clear();
            int updatesFound = 0;
            IReadOnlyList<TemplateSoftwareEntry>? currentInventory = _template?.SoftwareInventory;
            if (currentInventory is not null)
            {
                for (int i = 0; i < currentInventory.Count; i++)
                {
                    TemplateSoftwareEntry entry = currentInventory[i];
                    if (string.Equals(entry.Category, "builtin", StringComparison.OrdinalIgnoreCase)
                        || string.IsNullOrWhiteSpace(entry.WingetId))
                    {
                        continue;
                    }

                    if (latestVersions.TryGetValue(entry.WingetId, out string? latest)
                        && WingetVersionComparer.IsUpdateAvailable(entry.Version, latest))
                    {
                        _availableUpdatesByWingetId[entry.WingetId] = latest;
                        updatesFound++;
                    }
                }
            }

            for (int i = 0; i < FilteredInventoryApps.Count; i++)
            {
                InventoryAppItemViewModel item = FilteredInventoryApps[i];
                if (!string.IsNullOrWhiteSpace(item.WingetId)
                    && _availableUpdatesByWingetId.TryGetValue(item.WingetId, out string? latest))
                {
                    item.AvailableUpdateVersion = latest;
                }
                else
                {
                    item.AvailableUpdateVersion = null;
                }
            }

            Store.SetAvailableUpdates(_availableUpdatesByWingetId);
            HasCheckedAllUpToDate = updatesFound == 0;
            NotifyInventoryProperties();
        }
        catch (OperationCanceledException)
        {
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            if (!_disposed && generation == _openGeneration)
            {
                _showToast(Loc.Instance.SoftwareStoreCheckUpdates, ex.Message, ToastSeverity.Warning);
            }
        }
        finally
        {
            if (generation == _openGeneration)
            {
                IsCheckingUpdates = false;
                OnPropertyChanged(nameof(ShowAllUpToDateNotice));
            }
        }
    }

    [RelayCommand]
    private async Task UpdateSingleAppAsync(InventoryAppItemViewModel? item)
    {
        if (item is null || !item.CanUpdate || string.IsNullOrWhiteSpace(item.WingetId))
        {
            return;
        }

        var op = new TemplateSoftwareOperationRequest(
            WingetId: item.WingetId,
            DisplayName: item.DisplayName,
            Kind: TemplateSoftwareOperationKind.Upgrade,
            IconKey: item.Entry.IconKey);
        await SubmitOrAppendOperationsAsync([op]);
    }

    [RelayCommand]
    private async Task UpdateAllAppsAsync()
    {
        if (!HasUpdatableApps || _template?.SoftwareInventory is not { Count: > 0 } inventory)
        {
            return;
        }

        var ops = new List<TemplateSoftwareOperationRequest>();
        for (int i = 0; i < inventory.Count; i++)
        {
            TemplateSoftwareEntry entry = inventory[i];
            if (string.Equals(entry.Category, "builtin", StringComparison.OrdinalIgnoreCase)
                || string.IsNullOrWhiteSpace(entry.WingetId))
            {
                continue;
            }

            if (_availableUpdatesByWingetId.TryGetValue(entry.WingetId, out string? latest)
                && WingetVersionComparer.IsUpdateAvailable(entry.Version, latest))
            {
                ops.Add(new TemplateSoftwareOperationRequest(
                    WingetId: entry.WingetId,
                    DisplayName: entry.DisplayName,
                    Kind: TemplateSoftwareOperationKind.Upgrade,
                    IconKey: entry.IconKey));
            }
        }

        if (ops.Count > 0)
        {
            await SubmitOrAppendOperationsAsync(ops);
        }
    }

    [RelayCommand]
    private void UninstallApp(InventoryAppItemViewModel? item)
    {
        if (item is { CanUninstall: true })
        {
            ShowUninstallDialog(item.DisplayName);
        }
    }

    /// <summary>
    /// Sends the user to the template's Windows desktop. Many uninstallers ask questions even when they are told to
    /// run silently, so Sandvisor cannot run them in the background.
    /// </summary>
    private void ShowUninstallDialog(string displayName)
    {
        bool isPortable = _template?.SoftwareInventory?.Any(entry => entry.Source == TemplateSoftwareSource.Shortcut
            && string.Equals(entry.DisplayName, displayName, StringComparison.OrdinalIgnoreCase)) == true;
        _showDialog(new ModalDialogViewModel(
            kind: ModalDialogKind.Confirm,
            title: Loc.FormatApp("SoftwareStore.UninstallTitleFormat", displayName),
            message: string.Empty,
            primaryLabel: Loc.Instance.LibraryTemplateOpenDesktopButton,
            close: _closeDialog,
            cancelLabel: Loc.Instance.CommonCancel,
            onPrimaryAsync: OpenEditorDesktopAsync,
            steps:
            [
                isPortable ? Loc.Instance.SoftwareStoreUninstallStepDelete : Loc.Instance.SoftwareStoreUninstallStepRemove,
                Loc.Instance.SoftwareStoreUninstallStepLock,
            ]));
    }

    [RelayCommand]
    private async Task RefreshInventoryFromVmAsync()
    {
        if (!CanRefreshInventoryFromVm || _template is null)
        {
            return;
        }

        string targetTemplateId = _template.Id;
        int generation = _openGeneration;
        IsRefreshingInventory = true;
        long skeletonToken = FilteredInventoryApps.Count == 0 ? _inventorySkeletonGate.BeginLoad() : 0;
        bool completed = false;
        try
        {
            IpcResponse response = await _backend.SendAsync(
                new IpcRequest(
                    Guid.NewGuid().ToString("N"),
                    IpcCommands.RefreshTemplateSoftwareInventory,
                    TemplateId: targetTemplateId));
            if (_disposed || generation != _openGeneration)
            {
                return;
            }

            if (!response.Success)
            {
                _showToast(TemplateName, response.ErrorMessage ?? Loc.Instance.CommonError, ToastSeverity.Warning);
                return;
            }

            _catalog.InvalidateTemplateIconStamp(targetTemplateId);
            await _refreshStateAsync();
            completed = true;
        }
        finally
        {
            if (skeletonToken > 0)
            {
                _inventorySkeletonGate.EndLoad(skeletonToken, allowMinHold: completed);
            }

            if (generation == _openGeneration)
            {
                IsRefreshingInventory = false;
                OnPropertyChanged(nameof(CanRefreshInventoryFromVm));
            }
        }
    }

    [RelayCommand]
    private async Task RemoveQueuedItemAsync(SoftwareQueueItemViewModel? item)
    {
        if (item is { CanRemove: true })
        {
            _ = await ModifyJobAsync(TemplateSoftwareJobActions.RemoveQueued, targetWingetId: item.WingetId);
        }
    }

    /// <summary>
    /// Puts a failed app back into the queue that still runs.
    /// </summary>
    [RelayCommand]
    private async Task RetryQueueItemAsync(SoftwareQueueItemViewModel? item)
    {
        if (item is { IsFailed: true } && CanAppendToQueue)
        {
            await SubmitOrAppendOperationsAsync([item.ToOperation()]);
        }
    }

    [RelayCommand]
    private async Task CancelAllQueueItemsAsync()
    {
        if (CanStopQueue)
        {
            _ = await ModifyJobAsync(TemplateSoftwareJobActions.CancelAll);
        }
    }

    partial void OnAutoSealAfterInstallChanged(bool value)
    {
        if (!_isApplyingJobState && IsJobActiveForCurrentTemplate)
        {
            _ = ChangeJobAutoSealAsync(value);
        }
    }

    private async Task ChangeJobAutoSealAsync(bool autoSeal)
    {
        // An answer that the service gave before this change would flip the check box back.
        _pendingAutoSealChanges++;
        try
        {
            if (await ModifyJobAsync(TemplateSoftwareJobActions.SetAutoSeal, autoSeal: autoSeal))
            {
                return;
            }
        }
        finally
        {
            _pendingAutoSealChanges--;
        }

        SyncAutoSealFromJob();
    }

    private void SyncAutoSealFromJob()
    {
        if (_pendingAutoSealChanges > 0 || _job is not { IsRunning: true } job)
        {
            return;
        }

        _isApplyingJobState = true;
        try
        {
            AutoSealAfterInstall = job.AutoSeal;
        }
        finally
        {
            _isApplyingJobState = false;
        }
    }

    /// <summary>
    /// Changes the running job and shows its new state. Returns false after telling the user why that did not work.
    /// </summary>
    private async Task<bool> ModifyJobAsync(string action, string? targetWingetId = null, bool? autoSeal = null)
    {
        if (_template is null)
        {
            return false;
        }

        IpcResponse response = await _backend.SendAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommands.ModifyTemplateSoftwareJob,
                ModifyTemplateSoftwareJob: new ModifyTemplateSoftwareJobRequest(
                    TemplateId: _template.Id,
                    Action: action,
                    TargetWingetId: targetWingetId,
                    AutoSeal: autoSeal)));
        if (response.TemplateSoftwareJob is { } job)
        {
            PublishJobState(job, switchToQueueIfRunning: false);
        }

        if (!response.Success)
        {
            _showToast(TemplateName, response.ErrorMessage ?? Loc.Instance.CommonError, ToastSeverity.Warning);
        }

        return response.Success;
    }

    [RelayCommand]
    private void OpenStoreToAppendMore()
    {
        Mode = TemplateSoftwareModalMode.Store;
        NotifyAllComputedProperties();
    }

    [RelayCommand]
    private async Task OpenEditorDesktopAsync()
    {
        if (!CanOpenEditorDesktop || _template is null)
        {
            return;
        }

        IsOpeningDesktop = true;
        OnPropertyChanged(nameof(CanOpenEditorDesktop));
        try
        {
            string templateId = _template.Id;
            if (!IsJobActiveForCurrentTemplate)
            {
                _closeModal();
            }

            await _openEditorDesktopAsync(templateId);
        }
        finally
        {
            IsOpeningDesktop = false;
            OnPropertyChanged(nameof(CanOpenEditorDesktop));
        }
    }

    [RelayCommand]
    private async Task CloneAsNewTemplateAndEditAsync()
    {
        if (!IsReadOnlyTemplate || IsCloningForEdit || _template is null)
        {
            return;
        }

        string sourceTemplateId = _template.Id;
        int generation = _openGeneration;
        IsCloningForEdit = true;
        try
        {
            SoftwareTemplateRecord? cloned = await _cloneTemplateForEditAsync(sourceTemplateId);
            if (cloned is not null
                && !_disposed
                && generation == _openGeneration
                && string.Equals(_template?.Id, sourceTemplateId, StringComparison.OrdinalIgnoreCase))
            {
                OpenForTemplate(
                    cloned,
                    _globalSettings,
                    dependentSandboxCount: 0,
                    isMaintenanceOpen: false,
                    activeOrLatestJob: null,
                    preferInventoryTab: false);
            }
        }
        finally
        {
            IsCloningForEdit = false;
        }
    }

    [RelayCommand]
    private async Task FinalizeTemplateAsync()
    {
        if (_template is null || !ShowFinalizeButtonInInventory)
        {
            return;
        }

        string id = _template.Id;
        string name = _template.Name;
        _closeModal();
        await _sealTemplateAsync(id, name);
    }

    [RelayCommand]
    private void CloseOrRunInBackground()
    {
        _closeModal();
    }

    private async Task SubmitOrAppendOperationsAsync(List<TemplateSoftwareOperationRequest> operations, bool isRetry = false)
    {
        if (_template is null || IsReadOnlyTemplate || operations.Count == 0 || IsSubmittingJob)
        {
            return;
        }

        _isRetrySubmission = isRetry;
        string targetTemplateId = _template.Id;
        int generation = _openGeneration;
        if (IsJobActiveForCurrentTemplate)
        {
            IsSubmittingJob = true;
            try
            {
                IpcResponse appendResp = await _backend.SendAsync(
                    new IpcRequest(
                        Guid.NewGuid().ToString("N"),
                        IpcCommands.ModifyTemplateSoftwareJob,
                        ModifyTemplateSoftwareJob: new ModifyTemplateSoftwareJobRequest(
                            TemplateId: targetTemplateId,
                            Action: TemplateSoftwareJobActions.Append,
                            Operations: operations)));
                if (_disposed
                    || generation != _openGeneration
                    || !string.Equals(_template?.Id, targetTemplateId, StringComparison.OrdinalIgnoreCase))
                {
                    return;
                }

                if (!appendResp.Success)
                {
                    if (appendResp.TemplateSoftwareJob is not null)
                    {
                        PublishJobState(appendResp.TemplateSoftwareJob, switchToQueueIfRunning: false);
                    }

                    _showErrorDialog(appendResp.ErrorMessage ?? Loc.Instance.CommonError);
                    return;
                }

                Store.ClearSelection();
                if (appendResp.TemplateSoftwareJob is not null)
                {
                    PublishJobState(appendResp.TemplateSoftwareJob, switchToQueueIfRunning: true);
                }

                Mode = TemplateSoftwareModalMode.Queue;
                NotifyAllComputedProperties();
                _ = _refreshStateAsync();
            }
            finally
            {
                IsSubmittingJob = false;
            }

            return;
        }

        await StartNewJobAsync(operations, AutoSealAfterInstall, restartMaintenanceForNetwork: false);
    }

    private async Task StartNewJobAsync(
        List<TemplateSoftwareOperationRequest> operations,
        bool autoSeal,
        bool restartMaintenanceForNetwork)
    {
        if (_template is null || IsReadOnlyTemplate || IsSubmittingJob)
        {
            return;
        }

        string targetTemplateId = _template.Id;
        int generation = _openGeneration;
        IsSubmittingJob = true;
        try
        {
            bool needsTempInternet = _globalSettings?.TemplateNetworkMode == NetworkIsolationMode.AirGapped;
            IReadOnlyList<string> bootstrapPaths = await _catalog
                .PrepareVerifiedBootstrapAssetsAsync()
                .ConfigureAwait(true);

            // Re-verify the user did not close or switch templates while bootstrap assets downloaded.
            if (_disposed
                || generation != _openGeneration
                || IsReadOnlyTemplate
                || !string.Equals(_template?.Id, targetTemplateId, StringComparison.OrdinalIgnoreCase))
            {
                return;
            }

            var startReq = new StartTemplateSoftwareJobRequest(
                TemplateId: targetTemplateId,
                Operations: operations,
                AutoSeal: autoSeal,
                OpenRdpAfter: false,
                TemporaryAllowInternet: needsTempInternet,
                RestartMaintenanceForNetwork: restartMaintenanceForNetwork,
                StagedBootstrapPackagePaths: bootstrapPaths.Count > 0 ? bootstrapPaths : null);

            IpcResponse response = await _backend.SendAsync(
                new IpcRequest(
                    Guid.NewGuid().ToString("N"),
                    IpcCommands.StartTemplateSoftwareJob,
                    StartTemplateSoftwareJob: startReq));

            if (_disposed
                || generation != _openGeneration
                || !string.Equals(_template?.Id, targetTemplateId, StringComparison.OrdinalIgnoreCase))
            {
                return;
            }

            if (!response.Success)
            {
                if (string.Equals(response.ErrorCode, IpcErrorCodes.ElevationRequired, StringComparison.OrdinalIgnoreCase))
                {
                    _showToast(TemplateName, Loc.Instance.CommonElevationCancelled, ToastSeverity.Info);
                    return;
                }

                if (response.RequiresRestart == true)
                {
                    _pendingRestartOps = [.. operations];
                    _pendingRestartAutoSeal = autoSeal;
                    ShowAirGappedRestartConfirm = true;
                    return;
                }

                _showErrorDialog(response.ErrorMessage ?? Loc.Instance.CommonError);
                return;
            }

            Store.ClearSelection();
            ShowAirGappedRestartConfirm = false;
            if (response.TemplateSoftwareJob is not null)
            {
                if (_isRetrySubmission)
                {
                    Result.RetryOperationId = response.TemplateSoftwareJob.OperationId;
                }

                PublishJobState(response.TemplateSoftwareJob, switchToQueueIfRunning: true);
                StartJobPolling();
                _ = _refreshStateAsync();
            }
        }
        finally
        {
            IsSubmittingJob = false;
        }
    }

    private void StartJobPolling()
    {
        StopJobPolling();
        var cts = new CancellationTokenSource();
        _jobPollCts = cts;
        _ = PollJobLoopAsync(cts.Token);
    }

    private void StopJobPolling()
    {
        CancellationTokenSource? cts = Interlocked.Exchange(ref _jobPollCts, null);
        if (cts is not null)
        {
            cts.Cancel();
            cts.Dispose();
        }
    }

    private async Task PollJobLoopAsync(CancellationToken token)
    {
        try
        {
            while (!token.IsCancellationRequested && _template is not null)
            {
                await Task.Delay(1200, token).ConfigureAwait(true);
                if (token.IsCancellationRequested || _template is null)
                {
                    break;
                }

                IpcResponse resp = await _backend.SendAsync(
                    new IpcRequest(
                        Guid.NewGuid().ToString("N"),
                        IpcCommands.GetTemplateSoftwareJobProgress,
                        TemplateId: _template.Id),
                    token).ConfigureAwait(true);

                if (resp.Success && resp.TemplateSoftwareJob is not null)
                {
                    bool wasRunning = IsJobActiveForCurrentTemplate;
                    PublishJobState(resp.TemplateSoftwareJob, switchToQueueIfRunning: false);
                    if (wasRunning && resp.TemplateSoftwareJob.IsCompleted)
                    {
                        _catalog.InvalidateTemplateIconStamp(_template.Id);
                        await _refreshStateAsync().ConfigureAwait(true);
                        break;
                    }
                }
            }
        }
        catch (OperationCanceledException)
        {
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            AppDiagnostics.Debug("SoftwareStore", $"Job progress poll stopped: {ex.Message}");
        }
    }

    public void ApplyJobStateForTesting(TemplateSoftwareJobState job, bool switchToQueueIfRunning = true) =>
        ApplyJobState(job, switchToQueueIfRunning);

    internal void SetAvailableUpdateForTesting(string wingetId, string latestVersion)
    {
        _availableUpdatesByWingetId[wingetId] = latestVersion;
        for (int i = 0; i < FilteredInventoryApps.Count; i++)
        {
            if (string.Equals(FilteredInventoryApps[i].WingetId, wingetId, StringComparison.OrdinalIgnoreCase))
            {
                FilteredInventoryApps[i].AvailableUpdateVersion = latestVersion;
            }
        }

        Store.SetAvailableUpdates(_availableUpdatesByWingetId);
        HasCheckedAllUpToDate = false;
        NotifyInventoryProperties();
    }

    /// <summary>
    /// Shows a job state that another page received.
    /// </summary>
    public void SyncJob(TemplateSoftwareJobState job)
    {
        if (!ReferenceEquals(job, _job))
        {
            ApplyJobState(job, switchToQueueIfRunning: false);
        }
    }

    private void PublishJobState(TemplateSoftwareJobState job, bool switchToQueueIfRunning)
    {
        ApplyJobState(job, switchToQueueIfRunning);
        _publishJob(job);
    }

    private void ApplyJobState(TemplateSoftwareJobState job, bool switchToQueueIfRunning)
    {
        if (_template is null
            || !string.Equals(job.TemplateId, _template.Id, StringComparison.OrdinalIgnoreCase))
        {
            return;
        }

        _job = job;
        IsJobActiveForCurrentTemplate = job.IsRunning;
        SyncAutoSealFromJob();
        UpdateQueueItems(job);
        QueueSteps[1].LabelKey = job.IsUpdateOnly ? "SoftwareStore.StepUpdate" : "Apps.WizardProgressStepInstall";
        QueueSteps[2].LabelKey = InstallStepItem.GetFinalizeLabelKey(job);
        InstallStepItem.SetActive(QueueSteps, SoftwareJobText.GetStepIndex(job));
        QueueLogText = job.LogTail ?? string.Empty;
        OnPropertyChanged(nameof(HasQueueLog));

        Store.SetQueuedPackages(job.IsRunning
            ? job.Items
                .Where(static item => item.IsPending)
                .Select(static item => item.WingetId)
                .ToHashSet(StringComparer.OrdinalIgnoreCase)
            : []);

        if (job.IsRunning)
        {
            if (switchToQueueIfRunning)
            {
                Mode = TemplateSoftwareModalMode.Queue;
            }
        }
        else if (job.IsCompleted)
        {
            StopJobPolling();
            IsFinishedAutoSealed = job.AutoSealed;
            Result.Show(job);
            if (Mode == TemplateSoftwareModalMode.Queue || switchToQueueIfRunning)
            {
                Mode = TemplateSoftwareModalMode.Finished;
            }
        }

        NotifyAllComputedProperties();
    }

    private void UpdateQueueItems(TemplateSoftwareJobState job)
    {
        while (QueueItems.Count > job.Items.Count)
        {
            QueueItems.RemoveAt(QueueItems.Count - 1);
        }

        for (int i = 0; i < job.Items.Count; i++)
        {
            TemplateSoftwareJobItemState itemState = job.Items[i];
            if (i < QueueItems.Count
                && string.Equals(QueueItems[i].WingetId, itemState.WingetId, StringComparison.OrdinalIgnoreCase))
            {
                QueueItems[i].Update(itemState);
            }
            else if (i < QueueItems.Count)
            {
                QueueItems[i] = new SoftwareQueueItemViewModel(itemState);
            }
            else
            {
                QueueItems.Add(new SoftwareQueueItemViewModel(itemState));
            }

            QueueItems[i].BindIcon(_catalog, _template);
        }
    }

    private void RebuildInventoryLists()
    {
        FilteredInventoryApps.Clear();
        BuiltInInventoryApps.Clear();
        if (_template is null)
        {
            NotifyInventoryProperties();
            return;
        }

        IReadOnlyList<TemplateSoftwareEntry> sourceEntries;
        if (_template.SoftwareInventory is { Count: > 0 } scannedInventory)
        {
            sourceEntries = scannedInventory;
        }
        else if (_template.InstalledSoftware is { Count: > 0 } legacyNames)
        {
            var synthesized = new List<TemplateSoftwareEntry>(legacyNames.Count);
            for (int i = 0; i < legacyNames.Count; i++)
            {
                string name = legacyNames[i];
                if (!string.IsNullOrWhiteSpace(name))
                {
                    synthesized.Add(new TemplateSoftwareEntry(
                        DisplayName: name,
                        WingetId: null,
                        Version: null,
                        Publisher: null,
                        Category: null,
                        Source: TemplateSoftwareSource.Manual));
                }
            }

            sourceEntries = synthesized;
        }
        else
        {
            NotifyInventoryProperties();
            return;
        }

        for (int i = 0; i < sourceEntries.Count; i++)
        {
            TemplateSoftwareEntry entry = sourceEntries[i];
            var vm = new InventoryAppItemViewModel(entry, IsReadOnlyTemplate);
            vm.IconBitmap = _catalog.TryGetTemplateEntryIcon(_template.Id, entry, out bool needsLightPlate);
            vm.NeedsLightBackdrop = needsLightPlate;
            if (!string.IsNullOrWhiteSpace(entry.WingetId)
                && _availableUpdatesByWingetId.TryGetValue(entry.WingetId, out string? availableVer))
            {
                if (WingetVersionComparer.IsUpdateAvailable(entry.Version, availableVer))
                {
                    vm.AvailableUpdateVersion = availableVer;
                }
                else
                {
                    _availableUpdatesByWingetId.Remove(entry.WingetId);
                }
            }

            if (vm.IsSystemBuiltIn)
            {
                BuiltInInventoryApps.Add(vm);
                continue;
            }

            bool include = InventoryFilter switch
            {
                InventorySourceFilter.Store => vm.IsStoreManaged,
                InventorySourceFilter.Manual => vm.IsManual,
                _ => true,
            };
            if (include)
            {
                FilteredInventoryApps.Add(vm);
            }
        }

        NotifyInventoryProperties();
    }

    private void CancelUpdateCheck()
    {
        CancellationTokenSource? cts = Interlocked.Exchange(ref _updateCheckCts, null);
        if (cts is not null)
        {
            cts.Cancel();
            cts.Dispose();
        }
    }

    private void OnStoreSelectionChanged()
    {
        OnPropertyChanged(nameof(StorePrimaryActionText));
        OnPropertyChanged(nameof(CanSubmitSelection));
    }

    protected override void OnPropertyChanged(System.ComponentModel.PropertyChangedEventArgs e)
    {
        base.OnPropertyChanged(e);
        if (e.PropertyName == nameof(CanOpenEditorDesktop))
        {
            Store.CanOpenDesktop = CanOpenEditorDesktop;
        }
    }

    private void OnIconsUpdated()
    {
        if (_disposed)
        {
            return;
        }

        if (_template is not null)
        {
            for (int i = 0; i < FilteredInventoryApps.Count; i++)
            {
                InventoryAppItemViewModel item = FilteredInventoryApps[i];
                item.IconBitmap = _catalog.TryGetTemplateEntryIcon(_template.Id, item.Entry, out bool lightPlate);
                item.NeedsLightBackdrop = lightPlate;
            }

            for (int i = 0; i < BuiltInInventoryApps.Count; i++)
            {
                InventoryAppItemViewModel item = BuiltInInventoryApps[i];
                item.IconBitmap = _catalog.TryGetTemplateEntryIcon(_template.Id, item.Entry, out bool lightPlate);
                item.NeedsLightBackdrop = lightPlate;
            }
        }

        for (int i = 0; i < QueueItems.Count; i++)
        {
            QueueItems[i].BindIcon(_catalog, _template);
        }

        Result.RefreshIcons();
    }

    private int CountUserInstalledApps() => CountUserInstalledApps(_template);

    /// <summary>
    /// Counts the sandboxes that use a template and tells whether it is being edited. The service lists running
    /// editors only for administrators, so <paramref name="editingTemplateIds"/> covers everyone else.
    /// </summary>
    internal static (int DependentSandboxCount, bool IsMaintenanceOpen) ResolveTemplateRuntimeUsage(
        SandvisorStateDocument state,
        IReadOnlyList<RunningSandboxInfo> runningSandboxes,
        IReadOnlyList<string> editingTemplateIds,
        string templateId)
    {
        int dependentSandboxCount = 0;
        HashSet<string> persistedSandboxIds = new(StringComparer.OrdinalIgnoreCase);
        for (int i = 0; i < state.Sandboxes.Count; i++)
        {
            SandboxProfile sb = state.Sandboxes[i];
            persistedSandboxIds.Add(sb.Id);
            if (string.Equals(sb.TemplateId, templateId, StringComparison.OrdinalIgnoreCase))
            {
                dependentSandboxCount++;
            }
        }

        bool isMaintenanceOpen = editingTemplateIds.Contains(templateId, StringComparer.OrdinalIgnoreCase);
        string maintId = $"maint-{templateId}";
        for (int i = 0; i < runningSandboxes.Count; i++)
        {
            RunningSandboxInfo running = runningSandboxes[i];
            if (running.IsTemplateMaintenance
                || string.Equals(running.SandboxId, maintId, StringComparison.OrdinalIgnoreCase))
            {
                if (string.Equals(running.SandboxId, maintId, StringComparison.OrdinalIgnoreCase)
                    || string.Equals(running.MaintenanceTemplateId, templateId, StringComparison.OrdinalIgnoreCase))
                {
                    isMaintenanceOpen = true;
                }

                continue;
            }

            if (!persistedSandboxIds.Contains(running.SandboxId)
                && string.Equals(running.TemplateId, templateId, StringComparison.OrdinalIgnoreCase))
            {
                dependentSandboxCount++;
            }
        }

        return (dependentSandboxCount, isMaintenanceOpen);
    }

    internal static int CountUserInstalledApps(SoftwareTemplateRecord? template)
    {
        if (template?.SoftwareInventory is null)
        {
            return template?.InstalledSoftware?.Count ?? 0;
        }

        int count = 0;
        for (int i = 0; i < template.SoftwareInventory.Count; i++)
        {
            if (!string.Equals(template.SoftwareInventory[i].Category, "builtin", StringComparison.OrdinalIgnoreCase))
            {
                count++;
            }
        }

        return count;
    }

    private int CountUpdatableApps()
    {
        if (_template?.SoftwareInventory is not { Count: > 0 } inventory
            || _availableUpdatesByWingetId.Count == 0)
        {
            return 0;
        }

        int count = 0;
        for (int i = 0; i < inventory.Count; i++)
        {
            TemplateSoftwareEntry entry = inventory[i];
            if (string.Equals(entry.Category, "builtin", StringComparison.OrdinalIgnoreCase)
                || string.IsNullOrWhiteSpace(entry.WingetId))
            {
                continue;
            }

            if (_availableUpdatesByWingetId.TryGetValue(entry.WingetId, out string? latest)
                && WingetVersionComparer.IsUpdateAvailable(entry.Version, latest))
            {
                count++;
            }
        }

        return count;
    }

    private void NotifyInventoryProperties()
    {
        OnPropertyChanged(nameof(InstalledUserAppCount));
        OnPropertyChanged(nameof(HasInstalledUserApps));
        OnPropertyChanged(nameof(InstalledUserAppCountText));
        OnPropertyChanged(nameof(HasFilteredInventoryApps));
        OnPropertyChanged(nameof(ShowInventorySkeleton));
        OnPropertyChanged(nameof(ShowInventoryAppsList));
        OnPropertyChanged(nameof(ShowInventoryEmptyState));
        OnPropertyChanged(nameof(HasBuiltInApps));
        OnPropertyChanged(nameof(BuiltInDisclosureLabel));
        OnPropertyChanged(nameof(UpdatableAppCount));
        OnPropertyChanged(nameof(HasUpdatableApps));
        OnPropertyChanged(nameof(ShowAllUpToDateNotice));
        OnPropertyChanged(nameof(UpdateAllButtonText));
    }

    private void NotifyInventorySkeletonChanged()
    {
        OnPropertyChanged(nameof(IsInventoryRefreshPending));
        OnPropertyChanged(nameof(ShowInventorySkeleton));
        OnPropertyChanged(nameof(ShowInventoryAppsList));
        OnPropertyChanged(nameof(ShowInventoryEmptyState));
    }

    private void NotifyAllComputedProperties()
    {
        NotifyInventoryProperties();
        OnPropertyChanged(nameof(ReadOnlyCompactLabel));
        OnPropertyChanged(nameof(ReadOnlyBannerText));
        OnPropertyChanged(nameof(ShowReadOnlyIndicator));
        OnPropertyChanged(nameof(ShowAutoSealOption));
        OnPropertyChanged(nameof(ShowAirGappedRestartBanner));
        OnPropertyChanged(nameof(ShowAirGappedTempInternetIndicator));
        OnPropertyChanged(nameof(ShowRdpActiveBanner));
        OnPropertyChanged(nameof(ShowToolbarRefreshInventoryButton));
        OnPropertyChanged(nameof(ShowFinalizeButtonInInventory));
        OnPropertyChanged(nameof(StorePrimaryActionText));
        OnPropertyChanged(nameof(ShowReadOnlyFooter));
        OnPropertyChanged(nameof(ShowStoreFooter));
        OnPropertyChanged(nameof(ShowModalFooter));
        OnPropertyChanged(nameof(CanRefreshInventoryFromVm));
        OnPropertyChanged(nameof(CanOpenEditorDesktop));
        OnPropertyChanged(nameof(ShowHeaderStatusText));
        OnPropertyChanged(nameof(HeaderStatusText));
        OnPropertyChanged(nameof(ShowReturnToQueueButton));
        OnPropertyChanged(nameof(CanAppendToQueue));
        OnPropertyChanged(nameof(CanStopQueue));
        OnPropertyChanged(nameof(ShowQueueAutoSealOption));
        OnPropertyChanged(nameof(StopQueueText));
        OnPropertyChanged(nameof(CanSubmitSelection));
    }
}
